"""Bounded client-side HTML analysis, using SiteCheck's pinned HTTP/HTTPS connections."""

import http.client
import logging
import ssl
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path
from threading import BoundedSemaphore
from urllib.parse import urlsplit

from schemas.api import APIStatus as S
from services.client_side.document_client import (
    fetch_document,
    load_robots_policy,
    normalize_target,
    redirect_target,
)
from services.client_side.html_analysis import analyze_html
from services.common import process_runner
from services.common.deadline import (
    DOCUMENT_ANALYSIS_SECONDS,
    DeadlineExceeded,
    within_deadline,
)
from services.common.document_fetch import HTML_LIMIT, ContentUnavailable, check_robots
from services.common.domains import DOMAIN_PATTERN
from services.common.network import DestinationBlocked
from services.common.outcomes import http_failure, mark_failure
from services.common.redirects import (
    MAX_REDIRECTS,
    REDIRECT_CODES,
    RedirectLimit,
    RedirectLoop,
    RedirectTrail,
)
from services.common.ttl_cache import TTLCache
from services.common.web_target import build_page_target, display_url
from services.common.worker_limits import limit_memory

logger = logging.getLogger("uvicorn.error")

HTML_MEDIA_TYPES = ("text/html", "application/xhtml+xml")
WORKER_TIMEOUT = 20
WORKERS = BoundedSemaphore(2)
RESULT_PREFIX = "SITECHECK_CLIENT_RESULT:"
CACHE_TTL = 10 * 60

CACHE = TTLCache(
    ttl=CACHE_TTL,
    max_entries=128,
    cacheable=lambda result: result.get("status") == "ok",
)


def validate_page_target(hostname, path="/", scheme="https"):
    """Validate an initial page path; redirects use the existing document policy."""
    return normalize_target(hostname, build_page_target(hostname, path, scheme))


def new_report(hostname, target_url=None):
    return {
        "hostname": hostname,
        "target_url": target_url
        or (
            f"https://{hostname}/"
            if isinstance(hostname, str) and DOMAIN_PATTERN.fullmatch(hostname)
            else None
        ),
        "page_url": None,
        "source": "Static HTML analysis",
        "checked_at": datetime.now(timezone.utc).isoformat(),
        "status": "partial",
        "http_status": None,
        "redirect_count": 0,
        "start_protocol": urlsplit(target_url).scheme.upper() if target_url else None,
        "last_attempted_url": None,
        "failure_stage": None,
        "final_protocol": None,
        "http_fallback": False,
        "https_downgrade": False,
        "summary": None,
        "scripts": [],
        "external_hosts": [],
        "mixed_content": [],
        "forms": [],
        "event_handlers": [],
        "meta_refresh": [],
        "dependencies": [],
        "libraries": [],
        "iframes": [],
        "tracking": [],
        "websockets": [],
        "truncated": False,
        "error": None,
        "note": None,
        "cache_ttl": CACHE_TTL,
    }


def _analyze_page(hostname, scheme, path):
    """Inspect one page and bounded same-host HTTP(S) redirects."""
    report = new_report(hostname, f"{scheme}://{hostname}{path}")
    report["start_protocol"] = scheme.upper()
    robots_by_scheme = {}
    stage = "target"
    try:
        url = validate_page_target(hostname, path, scheme)
        trail = RedirectTrail(url, MAX_REDIRECTS)

        for hop in trail:
            current_scheme = urlsplit(url).scheme
            report["last_attempted_url"] = display_url(url)
            stage = "robots"
            if current_scheme not in robots_by_scheme:
                robots_by_scheme[current_scheme] = load_robots_policy(
                    hostname, current_scheme
                )
            check_robots(robots_by_scheme[current_scheme], url)

            stage = "page"
            status, body, body_limited, location = fetch_document(
                hostname, url, HTML_LIMIT, HTML_MEDIA_TYPES
            )
            report["http_status"] = status
            report["redirect_count"] = hop

            if status in REDIRECT_CODES:
                stage = "redirect"
                report["failure_stage"] = stage
                try:
                    target = trail.advance(redirect_target(hostname, url, location))
                except RedirectLimit:
                    report = mark_failure(
                        report, S.ERROR, "REDIRECT_LIMIT", "Page redirect limit reached"
                    )
                    return report, False
                except RedirectLoop:
                    report = mark_failure(
                        report, S.ERROR, "REDIRECT_LOOP", "Page redirect loop detected"
                    )
                    return report, False

                if current_scheme == "https" and urlsplit(target).scheme == "http":
                    report["https_downgrade"] = True

                url = target
                continue

            if status != 200 or body is None:
                report["failure_stage"] = stage
                report = mark_failure(
                    report,
                    http_failure(status)
                    if status in {401, 403, 407, 429, 451}
                    else S.UNAVAILABLE,
                    "UPSTREAM_HTTP_ERROR",
                    f"Page unavailable (HTTP {status})",
                )
                return report, False

            stage = "html"
            analysis = analyze_html(body, url)
            report.update(analysis)
            report["failure_stage"] = None
            report["final_protocol"] = current_scheme.upper()
            report["truncated"] = body_limited or analysis["truncated"]
            report["status"] = "partial" if report["truncated"] else "ok"

            notes = []
            if hop:
                notes.append(f"Followed {hop} redirect(s).")
            if body_limited:
                notes.append("HTML size limit reached; results may be incomplete.")
            if analysis["truncated"]:
                notes.append("Result list limit reached; some entries are not shown.")
            report["note"] = " ".join(notes) or None
            return report, False

    except ContentUnavailable as error:
        report = mark_failure(report, error.status, error.code, str(error))
    except DestinationBlocked:
        report = mark_failure(
            report,
            S.BLOCKED,
            "DESTINATION_BLOCKED",
            "Blocked non-public or unsupported destination",
        )
    except ssl.SSLError:
        # Never silently fall back because HTTPS certificate verification failed.
        report = mark_failure(
            report,
            S.UNAVAILABLE,
            "TLS_FAILED",
            "TLS connection or certificate verification failed",
        )
    except DeadlineExceeded:
        report = mark_failure(
            report, S.UNAVAILABLE, "TIMEOUT", "Page analysis time budget reached"
        )
    except OSError:
        report = mark_failure(
            report,
            S.UNAVAILABLE,
            "CONNECTION_FAILED",
            f"Unable to connect to the {current_scheme.upper() if report['last_attempted_url'] else scheme.upper()} {'robots.txt' if stage == 'robots' else 'page'}",
        )
        report["failure_stage"] = stage
        # No fallback after a page response, or after policy/TLS rejection.
        return report, scheme == "https" and report["http_status"] is None
    except (http.client.HTTPException, ValueError):
        report["error"] = f"Unable to inspect the {scheme.upper()} page"

    report["failure_stage"] = stage
    return report, False


@within_deadline(DOCUMENT_ANALYSIS_SECONDS)
def analyze_page(hostname, path="/", scheme="https"):
    """Analyze the selected path and scheme, with the existing HTTPS fallback."""
    try:
        target_url = validate_page_target(hostname, path, scheme)
    except (ValueError, ContentUnavailable):
        report = new_report(hostname)
        report = mark_failure(
            report, S.ERROR, "INVALID_TARGET", "Invalid or unsupported page target"
        )
        return report

    report, retry_http = _analyze_page(hostname, scheme, path)
    if not retry_http:
        return report

    report, _ = _analyze_page(hostname, "http", path)
    report["target_url"] = target_url
    report["start_protocol"] = scheme.upper()
    report["http_fallback"] = True
    note = "HTTPS connection unavailable; HTTP page attempted."
    report["note"] = " ".join(filter(None, [note, report["note"]]))
    return report


def run_worker(hostname, path="/", scheme="https"):
    """Run an isolated static analysis with a hard subprocess timeout."""
    target_url = validate_page_target(hostname, path, scheme)
    report = new_report(hostname, target_url)
    report["failure_stage"] = "worker"

    if not WORKERS.acquire(blocking=False):
        report = mark_failure(
            report,
            S.UNAVAILABLE,
            "BUSY",
            "Client-side analysis is busy. Try again later.",
        )
        return report

    try:
        result = process_runner.run_process(
            [
                sys.executable,
                "-m",
                "services.client_side.page_analysis",
                hostname,
                path,
                scheme,
            ],
            cwd=Path(__file__).resolve().parents[2],
            timeout=WORKER_TIMEOUT,
        )

        data = process_runner.worker_result(result, RESULT_PREFIX)
        if (
            data is not None
            and data.get("hostname") == hostname
            and data.get("target_url") == target_url
            and data.get("status") in {"ok", "partial"}
            and all(
                isinstance(data.get(key), list)
                for key in (
                    "scripts",
                    "external_hosts",
                    "mixed_content",
                    "forms",
                    "event_handlers",
                    "meta_refresh",
                    "dependencies",
                    "libraries",
                    "iframes",
                    "tracking",
                    "websockets",
                )
            )
            and (
                isinstance(data.get("summary"), dict)
                or (data.get("status") == "partial" and data.get("summary") is None)
            )
        ):
            return data

        logger.error(
            "Client-side analysis worker returned no valid result (exit=%s)",
            result.returncode,
        )
        report = mark_failure(
            report, S.ERROR, "WORKER_FAILED", "Client-side analysis worker failed"
        )

    except subprocess.TimeoutExpired:
        report = mark_failure(
            report, S.UNAVAILABLE, "WORKER_TIMEOUT", "Client-side analysis timed out"
        )

    except (OSError, ValueError):
        report = mark_failure(
            report,
            S.UNAVAILABLE,
            "WORKER_UNAVAILABLE",
            "Unable to run client-side analysis",
        )

    finally:
        WORKERS.release()

    return report


def get_page_analysis(hostname, path="/", scheme="https", refresh=False):
    """Cache complete results per selected URL and coalesce concurrent requests."""
    try:
        target_url = validate_page_target(hostname, path, scheme)
    except (ValueError, ContentUnavailable) as error:
        report = new_report(hostname)
        report["error"] = str(error)
        return report

    return CACHE.get_or_fetch(
        target_url,
        lambda: run_worker(hostname, path=path, scheme=scheme),
        refresh=refresh,
    )


if __name__ == "__main__":
    limit_memory()
    if len(sys.argv) != 4:
        sys.exit(2)

    hostname, path, scheme = sys.argv[1:]
    try:
        validate_page_target(hostname, path, scheme)
    except (ValueError, ContentUnavailable):
        sys.exit(2)

    report = analyze_page(hostname, path=path, scheme=scheme)
    print(RESULT_PREFIX + process_runner.encode_worker_result(report))
