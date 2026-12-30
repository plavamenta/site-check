"""Bounded client-side HTML analysis, using SiteCheck's pinned HTTP/HTTPS connections."""
from schemas.api import APIStatus as S
from services.common.outcomes import mark_failure, http_failure
import http.client
import json
import logging
import re
import ssl
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path
from threading import BoundedSemaphore
from urllib.parse import urlsplit

from services.common.worker_env import worker_env
from services.common.worker_limits import limit_memory
from services.client_side.html_analysis import analyze_html
from services.common.domains import DOMAIN_PATTERN
from services.common.ttl_cache import TTLCache
from services.discovery.content_discovery import (
    ContentUnavailable,
    HTML_LIMIT,
    MAX_REDIRECTS,
    REDIRECT_CODES,
    check_robots,
)
from services.client_side.document_client import (
    fetch_document,
    load_robots_policy,
    normalize_target,
    redirect_target,
)
from services.server_side.http_client import DestinationBlocked
from services.server_side.https_redirects import display_url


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
    if not isinstance(hostname, str) or not DOMAIN_PATTERN.fullmatch(hostname):
        raise ValueError("Invalid hostname")
    if scheme not in ("http", "https"):
        raise ValueError("Only HTTP and HTTPS are supported")
    if (
        not isinstance(path, str)
        or len(path) > 2048
        or not path.startswith("/")
        or path.startswith("//")
        or "\\" in path
        or "?" in path
        or "#" in path
        or not path.isascii()
        or any(ord(char) <= 32 or ord(char) == 127 for char in path)
        or re.search(r"%(?![0-9a-fA-F]{2})", path)
    ):
        raise ValueError("Invalid or unsupported URL path")

    return normalize_target(hostname, f"{scheme}://{hostname}{path}")


def new_report(hostname, target_url=None):
    return {
        "hostname": hostname,
        "target_url": target_url or (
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
        visited = {url}

        for hop in range(MAX_REDIRECTS + 1):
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
                if hop == MAX_REDIRECTS:
                    mark_failure(report, S.ERROR, "REDIRECT_LIMIT", "Page redirect limit reached")
                    return report, False

                target = redirect_target(hostname, url, location)
                if target in visited:
                    mark_failure(report, S.ERROR, "REDIRECT_LOOP", "Page redirect loop detected")
                    return report, False

                if current_scheme == "https" and urlsplit(target).scheme == "http":
                    report["https_downgrade"] = True

                visited.add(target)
                url = target
                continue

            if status != 200 or body is None:
                report["failure_stage"] = stage
                mark_failure(report, http_failure(status) if status in {401, 403, 407, 429, 451} else S.UNAVAILABLE,
                             "UPSTREAM_HTTP_ERROR", f"Page unavailable (HTTP {status})")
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
        mark_failure(report, error.status, error.code, str(error))
    except DestinationBlocked:
        mark_failure(report, S.BLOCKED, "DESTINATION_BLOCKED", "Blocked non-public or unsupported destination")
    except ssl.SSLError:
        # Never silently fall back because HTTPS certificate verification failed.
        mark_failure(report, S.UNAVAILABLE, "TLS_FAILED", "TLS connection or certificate verification failed")
    except OSError:
        report["error"] = f"Unable to connect to the {current_scheme.upper() if report['last_attempted_url'] else scheme.upper()} {'robots.txt' if stage == 'robots' else 'page'}"
        report["failure_stage"] = stage
        # No fallback after a page response, or after policy/TLS rejection.
        return report, scheme == "https" and report["http_status"] is None
    except (http.client.HTTPException, ValueError):
        report["error"] = f"Unable to inspect the {scheme.upper()} page"

    report["failure_stage"] = stage
    return report, False


def analyze_page(hostname, path="/", scheme="https"):
    """Analyze the selected path and scheme, with the existing HTTPS fallback."""
    try:
        target_url = validate_page_target(hostname, path, scheme)
    except (ValueError, ContentUnavailable):
        report = new_report(hostname)
        mark_failure(report, S.ERROR, "INVALID_TARGET", "Invalid or unsupported page target")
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
        mark_failure(report, S.UNAVAILABLE, "BUSY", "Client-side analysis is busy. Try again later.")
        return report

    try:
        result = subprocess.run(
            [
                sys.executable,
                "-m",
                "services.client_side.page_analysis",
                hostname,
                path,
                scheme,
            ],
            cwd=Path(__file__).resolve().parents[2],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=WORKER_TIMEOUT,
            check=False,
            env=worker_env(),
        )

        if result.returncode == 0:
            for line in reversed(result.stdout.splitlines()):
                if not line.startswith(RESULT_PREFIX):
                    continue

                data = json.loads(line[len(RESULT_PREFIX):])

                if (
                    isinstance(data, dict)
                    and data.get("hostname") == hostname
                    and data.get("target_url") == target_url
                    and data.get("status") in {"ok", "partial"}
                    and all(isinstance(data.get(key), list) for key in (
                        "scripts", "external_hosts", "mixed_content", "forms",
                        "event_handlers", "meta_refresh", "dependencies", "libraries",
                        "iframes", "tracking", "websockets",
                    ))
                    and (
                        isinstance(data.get("summary"), dict)
                        or (data.get("status") == "partial" and data.get("summary") is None)
                    )
                ):
                    return data

                break

        logger.error(
            "Client-side analysis worker returned no valid result (exit=%s)",
            result.returncode,
        )
        mark_failure(report, S.ERROR, "WORKER_FAILED", "Client-side analysis worker failed")

    except subprocess.TimeoutExpired:
        mark_failure(report, S.UNAVAILABLE, "WORKER_TIMEOUT", "Client-side analysis timed out")

    except (OSError, ValueError):
        mark_failure(report, S.UNAVAILABLE, "WORKER_UNAVAILABLE", "Unable to run client-side analysis")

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
    print(RESULT_PREFIX + json.dumps(report, ensure_ascii=True))
