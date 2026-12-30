import http.client
import logging
import re
import subprocess
import sys
from pathlib import Path
from threading import BoundedSemaphore
from urllib.parse import urljoin, urlsplit

from schemas.api import APIStatus as S
from services.common import process_runner
from services.common.deadline import (
    CONTENT_ANALYSIS_SECONDS,
    DeadlineExceeded,
    within_deadline,
)
from services.common.document_fetch import (
    HTML_LIMIT,
    ContentUnavailable,
    check_robots,
    document_redirect,
    fetch_document_bytes,
    normalize_document_target,
    robots_policy,
)
from services.common.domains import DOMAIN_PATTERN
from services.common.network import MAX_REDIRECTS, DestinationBlocked
from services.common.outcomes import http_failure, mark_failure
from services.common.redirects import (
    REDIRECT_CODES,
    RedirectLimit,
    RedirectLoop,
    RedirectTrail,
)
from services.common.worker_limits import limit_memory
from services.discovery.cloud_storage import (
    S3_PATH_HOST,
    identify_storage,
    is_storage_endpoint,
)

MAX_REFERENCES = 30
WORKER_TIMEOUT = 20
WORKERS = BoundedSemaphore(2)
RESULT_PREFIX = "SITECHECK_RESULT:"

BUCKET_NAME = re.compile(r"[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]")

# Read only attributes that already reference resources in the HTML.
RESOURCE_ATTRIBUTES = {
    "a": ("href",),
    "img": ("src", "srcset"),
    "script": ("src",),
    "link": ("href",),
    "source": ("src", "srcset"),
    "video": ("src", "poster"),
    "audio": ("src",),
    "iframe": ("src",),
}


def new_report(hostname):
    return {
        "hostname": hostname,
        "source": "Static HTML discovery",
        "status": "incomplete",
        "references": [],
        "http_status": None,
        "redirect_count": 0,
        "truncated": False,
        "error": None,
        "note": None,
    }


def is_valid_hostname(hostname):
    return isinstance(hostname, str) and DOMAIN_PATTERN.fullmatch(hostname) is not None


def storage_reference(value, page_url):
    """Recognize an explicit reference, never request its destination."""
    value = value.strip()
    if not value or len(value) > 4096:
        return None

    try:
        parsed = urlsplit(urljoin(page_url, value))
        host = (parsed.hostname or "").lower().rstrip(".")

        if (
            parsed.scheme not in ("http", "https")
            or parsed.username is not None
            or parsed.password is not None
            or parsed.port not in (None, 80 if parsed.scheme == "http" else 443)
            or not is_valid_hostname(host)
        ):
            return None
    except ValueError:
        return None

    storage = identify_storage(host)

    # The generic S3 REST endpoint can carry a bucket name in its path.
    path_style = S3_PATH_HOST.fullmatch(host)
    if path_style:
        storage = {
            "provider": "Amazon S3",
            "bucket": None,
            "region": path_style["region"],
            "endpoint_type": "REST API",
        }

    if storage is None:
        return None

    if path_style or host == "storage.googleapis.com":
        candidate = parsed.path.lstrip("/").split("/", 1)[0]

        # Common API route prefixes are not evidence of a bucket.
        if BUCKET_NAME.fullmatch(candidate) and candidate not in {
            "storage",
            "upload",
            "download",
            "api",
        }:
            storage["bucket"] = candidate

    # Do not expose query strings, signatures or object paths.
    return {
        **storage,
        "endpoint": host,
        "source": "HTML reference",
        "access_status": "not_verified",
    }


def extract_references(body, page_url):
    from bs4 import BeautifulSoup

    soup = BeautifulSoup(body, "html.parser")
    references = {}
    for tag in soup.find_all(list(RESOURCE_ATTRIBUTES)):
        for attribute in RESOURCE_ATTRIBUTES[tag.name]:
            value = tag.get(attribute)
            if not isinstance(value, str):
                continue

            values = [value]
            if attribute == "srcset":
                # Conservative parsing of ordinary URL/descriptor pairs.
                values = [
                    part.strip().split()[0] for part in value.split(",") if part.strip()
                ]

            for candidate in values:
                item = storage_reference(candidate, page_url)
                if item is None:
                    continue

                key = (item["provider"], item["bucket"], item["endpoint"])
                if key in references:
                    continue

                if len(references) >= MAX_REFERENCES:
                    return list(references.values()), True

                item["evidence"] = f"{tag.name}[{attribute}]"
                references[key] = item

    return list(references.values()), False


def normalize_target(hostname, url):
    """Cloud content discovery retains its HTTPS-only, same-host policy."""
    if not is_valid_hostname(hostname):
        raise ContentUnavailable("Invalid content discovery hostname")
    return normalize_document_target(
        hostname, url, storage_endpoint=is_storage_endpoint, https_only=True
    )


def redirect_target(hostname, current_url, location):
    return document_redirect(hostname, current_url, location, normalize_target)


def fetch_document(hostname, url, limit, media_types):
    return fetch_document_bytes(normalize_target(hostname, url), limit, media_types)


def load_robots_policy(hostname):
    return robots_policy(
        hostname,
        normalize_target(hostname, f"https://{hostname}/robots.txt"),
        fetch_document,
        redirect_target,
    )


@within_deadline(CONTENT_ANALYSIS_SECONDS)
def analyze_page(hostname):
    report = new_report(hostname)

    try:
        url = normalize_target(hostname, f"https://{hostname}/")
        robots = load_robots_policy(hostname)
        trail = RedirectTrail(url, MAX_REDIRECTS)

        for hop in trail:
            check_robots(robots, url)

            status, body, truncated, location = fetch_document(
                hostname, url, HTML_LIMIT, ("text/html", "application/xhtml+xml")
            )
            report["http_status"] = status
            report["redirect_count"] = hop

            if status in REDIRECT_CODES:
                try:
                    url = trail.advance(redirect_target(hostname, url, location))
                except RedirectLimit:
                    report = mark_failure(
                        report, S.ERROR, "REDIRECT_LIMIT", "Page redirect limit reached"
                    )
                    return report
                except RedirectLoop:
                    report = mark_failure(
                        report, S.ERROR, "REDIRECT_LOOP", "Page redirect loop detected"
                    )
                    return report
                # Recheck robots policy for the new path before requesting it.
                continue

            if status != 200 or body is None:
                report = mark_failure(
                    report,
                    http_failure(status)
                    if status in {401, 403, 407, 429, 451}
                    else S.UNAVAILABLE,
                    "UPSTREAM_HTTP_ERROR",
                    f"Page unavailable (HTTP {status})",
                )
                return report

            references, limited = extract_references(body, url)
            report["references"] = references
            report["truncated"] = truncated or limited

            if references:
                report["status"] = "found"
            elif not report["truncated"]:
                report["status"] = "no_reference"

            notes = []
            if report["redirect_count"]:
                notes.append(f"Followed {report['redirect_count']} HTTPS redirect(s).")
            if report["truncated"]:
                notes.append("HTML or reference limit reached.")

            report["note"] = " ".join(notes) or None
            return report

    except ContentUnavailable as err:
        report = mark_failure(report, err.status, err.code, str(err))
    except DestinationBlocked:
        report = mark_failure(
            report,
            S.BLOCKED,
            "DESTINATION_BLOCKED",
            "Blocked non-public or unsupported destination",
        )
    except DeadlineExceeded:
        report = mark_failure(
            report, S.UNAVAILABLE, "TIMEOUT", "Content discovery time budget reached"
        )
    except (OSError, http.client.HTTPException, ValueError):
        report = mark_failure(
            report,
            S.UNAVAILABLE,
            "LOOKUP_UNAVAILABLE",
            "Unable to inspect the HTTPS page",
        )

    return report


def get_content_discovery(hostname):
    """Run a bounded, isolated HTML analysis worker."""
    report = new_report(hostname)

    if not is_valid_hostname(hostname):
        report = mark_failure(report, S.ERROR, "INVALID_TARGET", "Invalid hostname")
        return report

    if not WORKERS.acquire(blocking=False):
        report = mark_failure(
            report, S.UNAVAILABLE, "BUSY", "Content discovery is busy. Try again later."
        )
        return report

    try:
        result = process_runner.run_process(
            [
                sys.executable,
                "-m",
                "services.discovery.content_discovery",
                hostname,
            ],
            cwd=Path(__file__).resolve().parents[2],
            timeout=WORKER_TIMEOUT,
        )

        data = process_runner.worker_result(result, RESULT_PREFIX)
        if (
            data is not None
            and data.get("hostname") == hostname
            and data.get("status") in ("found", "no_reference", "incomplete")
            and isinstance(data.get("references"), list)
        ):
            return data

        report = mark_failure(
            report, S.ERROR, "WORKER_FAILED", "Content discovery worker failed"
        )

    except subprocess.TimeoutExpired:
        report = mark_failure(
            report, S.UNAVAILABLE, "WORKER_TIMEOUT", "Content discovery timed out"
        )
    except (OSError, ValueError):
        report = mark_failure(
            report,
            S.UNAVAILABLE,
            "WORKER_UNAVAILABLE",
            "Unable to run content discovery",
        )

    finally:
        WORKERS.release()

    return report


if __name__ == "__main__":
    limit_memory()
    logging.disable(logging.CRITICAL)

    if len(sys.argv) != 2 or not is_valid_hostname(sys.argv[1]):
        sys.exit(2)

    result = analyze_page(sys.argv[1])

    print(RESULT_PREFIX + process_runner.encode_worker_result(result))
