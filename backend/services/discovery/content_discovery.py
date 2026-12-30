from schemas.api import APIStatus as S
from services.common.outcomes import ServiceFailure, mark_failure, http_failure
import asyncio
import http.client
import json
import logging
import re
import subprocess
import sys
from datetime import timedelta
from pathlib import Path
from threading import BoundedSemaphore
from time import sleep
from urllib.parse import urljoin, urlsplit, urlunsplit

from services.common.worker_env import worker_env
from services.common.worker_limits import limit_memory
from services.common.domains import DOMAIN_PATTERN
from services.common.network import MAX_REDIRECTS
from services.discovery.cloud_storage import identify_storage, REGION
from services.server_side.http_client import (
    DestinationBlocked,
    PublicHTTPSConnection,
    resolve_public_addresses,
    validate_destination,
)
from services.server_side.document_connection import connect_document


HTML_LIMIT = 1024 * 1024  # large real pages (github.com) exceed 512 KiB
ROBOTS_LIMIT = 512 * 1024
MAX_REFERENCES = 30
REDIRECT_CODES = {301, 302, 303, 307, 308}
WORKER_TIMEOUT = 20
WORKERS = BoundedSemaphore(2)
RESULT_PREFIX = "SITECHECK_RESULT:"

S3_PATH_HOST = re.compile(
    rf"s3(?:[.-](?P<region>{REGION}))?\.amazonaws\.com"
)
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


class ContentUnavailable(ServiceFailure):
    pass


def new_report(hostname):
    return {
        "hostname": hostname,
        "source": "Crawlee / HTML",
        "status": "incomplete",
        "references": [],
        "http_status": None,
        "redirect_count": 0,
        "truncated": False,
        "error": None,
        "note": None,
    }


def is_valid_hostname(hostname):
    return (
        isinstance(hostname, str)
        and DOMAIN_PATTERN.fullmatch(hostname) is not None
    )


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
            or parsed.port not in (
                None, 80 if parsed.scheme == "http" else 443
            )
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
        if (
            BUCKET_NAME.fullmatch(candidate)
            and candidate not in {"storage", "upload", "download", "api"}
        ):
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
                    part.strip().split()[0]
                    for part in value.split(",")
                    if part.strip()
                ]

            for candidate in values:
                item = storage_reference(candidate, page_url)
                if item is None:
                    continue

                key = (
                    item["provider"], item["bucket"], item["endpoint"]
                )
                if key in references:
                    continue

                if len(references) >= MAX_REFERENCES:
                    return list(references.values()), True

                item["evidence"] = f"{tag.name}[{attribute}]"
                references[key] = item

    return list(references.values()), False


def normalize_target(hostname, url):
    """Allow only HTTPS on the originally requested hostname and port."""
    if not is_valid_hostname(hostname):
        raise ContentUnavailable("Invalid content discovery hostname")

    if identify_storage(hostname) or S3_PATH_HOST.fullmatch(hostname):
        raise ContentUnavailable("Direct storage endpoints are not fetched", S.BLOCKED, "POLICY_BLOCKED")

    parsed, port = validate_destination(url)

    if (
        parsed.scheme != "https"
        or parsed.hostname != hostname
        or port != 443
    ):
        raise ContentUnavailable(
            "Redirect outside the requested HTTPS hostname was not followed", S.BLOCKED, "POLICY_BLOCKED"
        )

    path = parsed.path or "/"

    if (
        not path.startswith("/")
        or path.startswith("//")
        or not path.isascii()
        or any(char.isspace() for char in path)
    ):
        raise ContentUnavailable("Invalid redirect path")

    # Existing validate_destination also checks query parameter names/values.
    # Never include fragments, credentials or raw Location in the report.
    return urlunsplit(("https", hostname, path, parsed.query, ""))


def redirect_target(hostname, current_url, location):
    if (
        not location
        or len(location) > 4096
        or "\\" in location
        or any(ord(char) < 32 or ord(char) == 127 for char in location)
    ):
        raise ContentUnavailable("Missing or invalid redirect Location")

    return normalize_target(hostname, urljoin(current_url, location))


def fetch_document(hostname, url, limit, media_types):
    """Use the existing pinned HTTPS connection and public IP validation."""
    url = normalize_target(hostname, url)
    parsed, port = validate_destination(url)
    addresses = resolve_public_addresses(parsed.hostname, port)

    path = parsed.path or "/"
    if parsed.query:
        path += "?" + parsed.query

    connection = connect_document(
        PublicHTTPSConnection,
        parsed.hostname,
        addresses,
        port
    )

    try:
        connection.request(
            "GET",
            path,
            headers={
                "User-Agent": "SiteCheck/1.0",
                "Accept": ", ".join(media_types),
                "Accept-Encoding": "identity",
                "Connection": "close",
            },
        )
        response = connection.getresponse()
        status = response.status

        if (
            response.getheader("CF-Mitigated", "").strip().lower()
            == "challenge"
        ):
            raise ContentUnavailable("Bot challenge detected", S.BLOCKED, "POLICY_BLOCKED")

        if status in REDIRECT_CODES:
            locations = [
                value for name, value in response.getheaders()
                if name.lower() == "location"
            ]
            location = locations[0] if len(locations) == 1 else None
            return status, None, False, location

        if status != 200:
            return status, None, False, None

        content_type = response.getheader(
            "Content-Type", ""
        ).split(";", 1)[0].strip().lower()

        if content_type not in media_types:
            raise ContentUnavailable("Unexpected document content type")

        encoding = response.getheader(
            "Content-Encoding", "identity"
        ).strip().lower()

        if encoding not in ("", "identity"):
            raise ContentUnavailable("Unsupported content encoding")

        body = response.read(limit + 1)
        return status, body[:limit], len(body) > limit, None
    finally:
        connection.close()


def load_robots_policy(hostname):
    from protego import Protego

    url = f"https://{hostname}/robots.txt"
    visited = {url}

    for hop in range(MAX_REDIRECTS + 1):
        status, body, truncated, location = fetch_document(
            hostname, url, ROBOTS_LIMIT, ("text/plain",)
        )

        if status in REDIRECT_CODES:
            if hop == MAX_REDIRECTS:
                raise ContentUnavailable("Robots redirect limit reached")

            target = redirect_target(hostname, url, location)
            if target in visited:
                raise ContentUnavailable("Robots redirect loop detected")

            visited.add(target)
            url = target
            continue

        if status in (404, 410):
            return None

        if status != 200 or body is None or truncated:
            raise ContentUnavailable(
                f"Robots policy unavailable (HTTP {status})",
                http_failure(status) if status != 200 else S.UNAVAILABLE, "ROBOTS_UNAVAILABLE"
            )

        return Protego.parse(body.decode("utf-8", errors="replace"))

    raise ContentUnavailable("Robots policy unavailable")


def check_robots(robots, url):
    if robots is None:
        return

    if not robots.can_fetch(url, "SiteCheck"):
        raise ContentUnavailable("Robots policy disallows this page", S.BLOCKED, "POLICY_BLOCKED")

    delay = robots.crawl_delay("SiteCheck") or 0
    rate = robots.request_rate("SiteCheck")

    if rate is not None or delay > 2:
        raise ContentUnavailable("Robots policy requires deferred crawling")

    if delay > 0:
        sleep(delay)


def analyze_page(hostname):
    report = new_report(hostname)

    try:
        url = normalize_target(hostname, f"https://{hostname}/")
        robots = load_robots_policy(hostname)
        visited = {url}

        for hop in range(MAX_REDIRECTS + 1):
            check_robots(robots, url)

            status, body, truncated, location = fetch_document(
                hostname, url, HTML_LIMIT,
                ("text/html", "application/xhtml+xml")
            )
            report["http_status"] = status
            report["redirect_count"] = hop

            if status in REDIRECT_CODES:
                if hop == MAX_REDIRECTS:
                    mark_failure(report, S.ERROR, "REDIRECT_LIMIT", "Page redirect limit reached")
                    return report

                target = redirect_target(hostname, url, location)

                if target in visited:
                    mark_failure(report, S.ERROR, "REDIRECT_LOOP", "Page redirect loop detected")
                    return report

                # Recheck robots policy for the new path before requesting it.
                visited.add(target)
                url = target
                continue

            if status != 200 or body is None:
                mark_failure(report, http_failure(status) if status in {401, 403, 407, 429, 451} else S.UNAVAILABLE,
                             "UPSTREAM_HTTP_ERROR", f"Page unavailable (HTTP {status})")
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
                notes.append(
                    f"Followed {report['redirect_count']} HTTPS redirect(s)."
                )
            if report["truncated"]:
                notes.append("HTML or reference limit reached.")

            report["note"] = " ".join(notes) or None
            return report

    except ContentUnavailable as err:
        mark_failure(report, err.status, err.code, str(err))
    except DestinationBlocked:
        mark_failure(report, S.BLOCKED, "DESTINATION_BLOCKED", "Blocked non-public or unsupported destination")
    except (OSError, http.client.HTTPException, ValueError):
        mark_failure(report, S.UNAVAILABLE, "LOOKUP_UNAVAILABLE", "Unable to inspect the HTTPS page")

    return report


async def crawl_one_page(hostname):
    from crawlee.crawlers import BasicCrawler
    from crawlee.storage_clients import MemoryStorageClient

    report = new_report(hostname)

    # This worker never calls Crawlee's HTTP client or enqueues links.
    # Robots policy is checked using the same pinned client as the page.
    crawler = BasicCrawler(
        storage_client=MemoryStorageClient(),
        max_requests_per_crawl=1,
        max_request_retries=0,
        max_session_rotations=0,
        use_session_pool=False,
        retry_on_blocked=False,
        respect_robots_txt_file=False,
        request_handler_timeout=timedelta(seconds=15),
        configure_logging=False,
    )

    @crawler.router.default_handler
    async def handler(context):
        nonlocal report

        if context.request.url != f"https://{hostname}/":
            mark_failure(report, S.ERROR, "WORKER_FAILED", "Unexpected crawler request")
            return

        report = await asyncio.to_thread(analyze_page, hostname)

    await crawler.run([f"https://{hostname}/"])

    if report["status"] == "incomplete" and not (
        report["error"] or report["note"]
    ):
        mark_failure(report, S.ERROR, "WORKER_FAILED", "Crawler did not complete page analysis")

    return report


def get_content_discovery(hostname):
    """Run a bounded isolated worker; keep Crawlee state out of FastAPI."""
    report = new_report(hostname)

    if not is_valid_hostname(hostname):
        mark_failure(report, S.ERROR, "INVALID_TARGET", "Invalid hostname")
        return report

    if not WORKERS.acquire(blocking=False):
        mark_failure(report, S.UNAVAILABLE, "BUSY", "Content discovery is busy. Try again later.")
        return report

    try:
        result = subprocess.run(
            [
                sys.executable, "-m",
                "services.discovery.content_discovery", hostname,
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
                if line.startswith(RESULT_PREFIX):
                    data = json.loads(line[len(RESULT_PREFIX):])
                    if (
                        isinstance(data, dict)
                        and data.get("hostname") == hostname
                        and data.get("status") in (
                            "found", "no_reference", "incomplete"
                        )
                        and isinstance(data.get("references"), list)
                    ):
                        return data
                    break

        mark_failure(report, S.ERROR, "WORKER_FAILED", "Content discovery worker failed")

    except subprocess.TimeoutExpired:
        mark_failure(report, S.UNAVAILABLE, "WORKER_TIMEOUT", "Content discovery timed out")
    except (OSError, ValueError):
        mark_failure(report, S.UNAVAILABLE, "WORKER_UNAVAILABLE", "Unable to run content discovery")

    finally:
        WORKERS.release()

    return report


if __name__ == "__main__":
    limit_memory()
    logging.disable(logging.CRITICAL)

    if len(sys.argv) != 2 or not is_valid_hostname(sys.argv[1]):
        sys.exit(2)

    try:
        result = asyncio.run(crawl_one_page(sys.argv[1]))
    except Exception:
        result = new_report(sys.argv[1])
        result["error"] = "Unable to initialize or run Crawlee"

    print(RESULT_PREFIX + json.dumps(result, ensure_ascii=True))
