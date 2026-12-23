"""HTTP/HTTPS document retrieval for Client-Side Analysis.

Cloud Storage Discovery retains its more restrictive HTTPS-only policy.
"""
from urllib.parse import urljoin, urlunsplit

from services.discovery.cloud_storage import identify_storage
from services.discovery.content_discovery import (
    ContentUnavailable, ROBOTS_LIMIT, MAX_REDIRECTS, REDIRECT_CODES,
    is_valid_hostname, S3_PATH_HOST,
)
from services.server_side.http_client import (
    DEFAULT_PORTS, PublicHTTPConnection, PublicHTTPSConnection,
    resolve_public_addresses, validate_destination,
)


def normalize_target(hostname, url):
    """Allow HTTP or HTTPS only on the original hostname and default port."""
    if not is_valid_hostname(hostname):
        raise ContentUnavailable("Invalid client-side hostname")

    if identify_storage(hostname) or S3_PATH_HOST.fullmatch(hostname):
        raise ContentUnavailable("Direct storage endpoints are not fetched")

    parsed, port = validate_destination(url)

    if (
        parsed.scheme not in ("http", "https")
        or parsed.hostname != hostname
        or port != DEFAULT_PORTS[parsed.scheme]
    ):
        raise ContentUnavailable(
            "Redirect outside the requested hostname or default port was not followed"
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
    return urlunsplit((parsed.scheme, hostname, path, parsed.query, ""))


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
    """Use the existing pinned HTTP/HTTPS connections and public IP validation."""
    url = normalize_target(hostname, url)
    parsed, port = validate_destination(url)
    addresses = resolve_public_addresses(parsed.hostname, port)

    path = parsed.path or "/"
    if parsed.query:
        path += "?" + parsed.query

    # DNS is verified and the socket is pinned separately at every hop.
    address = next((ip for ip in addresses if ":" not in ip), addresses[0])
    connection_class = (
        PublicHTTPSConnection if parsed.scheme == "https" else PublicHTTPConnection
    )
    connection = connection_class(parsed.hostname, address, port)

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
            raise ContentUnavailable("Bot challenge detected")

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


def load_robots_policy(hostname, scheme):
    from protego import Protego

    url = normalize_target(hostname, f"{scheme}://{hostname}/robots.txt")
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
                f"Robots policy unavailable (HTTP {status})"
            )

        return Protego.parse(body.decode("utf-8", errors="replace"))

    raise ContentUnavailable("Robots policy unavailable")
