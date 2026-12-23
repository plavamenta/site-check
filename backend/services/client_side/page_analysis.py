"""Bounded client-side HTML analysis, using SiteCheck's pinned HTTP/HTTPS connections."""

import http.client
import json
import logging
import ssl
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path
from threading import BoundedSemaphore
from urllib.parse import urlsplit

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


def new_report(hostname):
    return {
        "hostname": hostname,
        "page_url": None,
        "source": "Static HTML analysis",
        "checked_at": datetime.now(timezone.utc).isoformat(),
        "status": "partial",
        "http_status": None,
        "redirect_count": 0,
        "start_protocol": None,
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
        "truncated": False,
        "error": None,
        "note": None,
        "cache_ttl": CACHE_TTL,
    }


def _analyze_page(hostname, scheme):
    """Inspect one homepage and bounded same-host HTTP(S) redirects."""
    report = new_report(hostname)
    report["start_protocol"] = scheme.upper()
    robots_by_scheme = {}
    try:
        url = normalize_target(hostname, f"{scheme}://{hostname}/")
        visited = {url}

        for hop in range(MAX_REDIRECTS + 1):
            current_scheme = urlsplit(url).scheme
            if current_scheme not in robots_by_scheme:
                robots_by_scheme[current_scheme] = load_robots_policy(
                    hostname, current_scheme
                )
            check_robots(robots_by_scheme[current_scheme], url)

            status, body, body_limited, location = fetch_document(
                hostname, url, HTML_LIMIT, HTML_MEDIA_TYPES
            )
            report["http_status"] = status
            report["redirect_count"] = hop

            if status in REDIRECT_CODES:
                if hop == MAX_REDIRECTS:
                    report["error"] = "Page redirect limit reached"
                    return report, False

                target = redirect_target(hostname, url, location)
                if target in visited:
                    report["error"] = "Page redirect loop detected"
                    return report, False

                if current_scheme == "https" and urlsplit(target).scheme == "http":
                    report["https_downgrade"] = True

                visited.add(target)
                url = target
                continue

            if status != 200 or body is None:
                report["error"] = f"Page unavailable (HTTP {status})"
                return report, False

            analysis = analyze_html(body, url)
            report.update(analysis)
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
        report["error"] = str(error)
    except DestinationBlocked:
        report["error"] = "Blocked non-public or unsupported destination"
    except ssl.SSLError:
        # Never silently fall back because HTTPS certificate verification failed.
        report["error"] = "TLS connection or certificate verification failed"
    except OSError:
        report["error"] = f"Unable to connect to the {scheme.upper()} page"
        # No fallback after a page response, or after policy/TLS rejection.
        return report, scheme == "https" and report["http_status"] is None
    except (http.client.HTTPException, ValueError):
        report["error"] = f"Unable to inspect the {scheme.upper()} page"

    return report, False


def analyze_page(hostname):
    """Prefer HTTPS, independently of the scheme entered on the home page."""
    report, retry_http = _analyze_page(hostname, "https")
    if not retry_http:
        return report

    report, _ = _analyze_page(hostname, "http")
    report["http_fallback"] = True
    note = "HTTPS connection unavailable; HTTP homepage attempted."
    report["note"] = " ".join(filter(None, [note, report["note"]]))
    return report


def run_worker(hostname):
    """Run an isolated static analysis with a hard subprocess timeout."""
    report = new_report(hostname)

    if not WORKERS.acquire(blocking=False):
        report["error"] = "Client-side analysis is busy. Try again later."
        return report

    try:
        result = subprocess.run(
            [
                sys.executable,
                "-m",
                "services.client_side.page_analysis",
                hostname,
            ],
            cwd=Path(__file__).resolve().parents[2],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=WORKER_TIMEOUT,
            check=False,
        )

        if result.returncode == 0:
            for line in reversed(result.stdout.splitlines()):
                if not line.startswith(RESULT_PREFIX):
                    continue

                data = json.loads(line[len(RESULT_PREFIX):])

                if (
                    isinstance(data, dict)
                    and data.get("hostname") == hostname
                    and data.get("status") in {"ok", "partial"}
                    and all(isinstance(data.get(key), list) for key in (
                        "scripts", "external_hosts", "mixed_content", "forms",
                        "event_handlers", "meta_refresh",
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
        report["error"] = "Client-side analysis worker failed"

    except subprocess.TimeoutExpired:
        report["error"] = "Client-side analysis timed out"

    except (OSError, ValueError):
        report["error"] = "Unable to run client-side analysis"

    finally:
        WORKERS.release()

    return report


def get_page_analysis(hostname):
    """Reuse complete reports and deduplicate concurrent requests per host."""
    if not isinstance(hostname, str) or not DOMAIN_PATTERN.fullmatch(hostname):
        report = new_report(hostname)
        report["error"] = "Invalid hostname"
        return report

    return CACHE.get_or_fetch(hostname, lambda: run_worker(hostname))


if __name__ == "__main__":
    if len(sys.argv) != 2 or not DOMAIN_PATTERN.fullmatch(sys.argv[1]):
        sys.exit(2)

    # No Crawlee instance: one bounded HTML document is enough.
    report = analyze_page(sys.argv[1])
    print(RESULT_PREFIX + json.dumps(report, ensure_ascii=True))
