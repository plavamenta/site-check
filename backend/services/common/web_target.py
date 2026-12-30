"""Shared URL syntax and redirect policy for analyzed public destinations."""

import ipaddress
import re
from urllib.parse import parse_qsl, urljoin, urlsplit, urlunsplit

from services.common.domains import DOMAIN_PATTERN
from services.common.network import DestinationBlocked, classify_ip

ALLOWED_PORTS = {"http": {80, 8080}, "https": {443, 8443}}
DEFAULT_PORTS = {"http": 80, "https": 443}
MAX_URL_LENGTH = 4096
MAX_PATH_LENGTH = 2048
ALLOWED_QUERY_PARAMETERS = {
    "lang",
    "language",
    "locale",
    "hl",
    "page",
    "sort",
    "order",
    "view",
}
INVALID_ESCAPE = re.compile(r"%(?![0-9a-fA-F]{2})")


class InvalidURLSyntax(DestinationBlocked):
    pass


class ScopeBlocked(DestinationBlocked):
    pass


def safe_url_text(value):
    return (
        isinstance(value, str)
        and bool(value)
        and len(value) <= MAX_URL_LENGTH
        and value.isascii()
        and "\\" not in value
        and not any(ord(char) <= 32 or ord(char) == 127 for char in value)
    )


def valid_path(path):
    return (
        isinstance(path, str)
        and len(path) <= MAX_PATH_LENGTH
        and path.startswith("/")
        and not path.startswith("//")
        and safe_url_text(path)
        and not INVALID_ESCAPE.search(path)
        and "?" not in path
        and "#" not in path
    )


def build_page_target(hostname, path="/", scheme="https"):
    if not isinstance(hostname, str) or not DOMAIN_PATTERN.fullmatch(hostname):
        raise ValueError("Invalid hostname")
    if scheme not in DEFAULT_PORTS:
        raise ValueError("Only HTTP and HTTPS are supported")
    if not valid_path(path):
        raise ValueError("Invalid or unsupported URL path")
    return f"{scheme}://{hostname}{path}"


def validate_query(parsed):
    if not parsed.query:
        return
    if parsed.scheme != "https":
        raise DestinationBlocked("Query parameters over HTTP are not followed")
    if INVALID_ESCAPE.search(parsed.query):
        raise DestinationBlocked("Invalid query parameters")
    try:
        parameters = parse_qsl(
            parsed.query, keep_blank_values=True, strict_parsing=True, max_num_fields=20
        )
    except ValueError:
        raise DestinationBlocked("Invalid query parameters") from None
    for key, value in parameters:
        if key.lower() not in ALLOWED_QUERY_PARAMETERS:
            raise DestinationBlocked("Unapproved query parameter detected")
        if not re.fullmatch(r"[a-zA-Z0-9_-]{0,32}", value):
            raise DestinationBlocked("Potentially sensitive query value")


def validate_destination(url):
    # Validate before urlsplit/urljoin: urllib may silently strip C0/space.
    if not safe_url_text(url):
        raise InvalidURLSyntax("Invalid destination URL")
    try:
        parsed = urlsplit(url)
        host = parsed.hostname
        port = parsed.port
    except ValueError:
        raise DestinationBlocked("Invalid destination authority or port") from None
    if parsed.scheme not in ALLOWED_PORTS:
        raise DestinationBlocked("Unsupported protocol")
    if not host:
        raise DestinationBlocked("Missing hostname")
    if parsed.username is not None or parsed.password is not None:
        raise DestinationBlocked("Credentials in URL")
    # Scoped IPv6 and encoded hostnames are not legitimate targets.
    if "%" in host:
        raise DestinationBlocked("Invalid hostname")
    try:
        literal = ipaddress.ip_address(host)
    except ValueError:
        literal = None
    if literal is not None:
        category = classify_ip(str(literal))
        if category != "Public":
            raise DestinationBlocked(f"Blocked destination: {category}", str(literal))
    elif not DOMAIN_PATTERN.fullmatch(host.rstrip(".")):
        raise DestinationBlocked("Invalid hostname")
    if parsed.netloc.endswith(":"):
        raise DestinationBlocked("Invalid destination port")
    port = port if port is not None else DEFAULT_PORTS[parsed.scheme]
    if port not in ALLOWED_PORTS[parsed.scheme]:
        raise DestinationBlocked(f"Unsupported web port: {port}")
    if not valid_path(parsed.path or "/"):
        raise InvalidURLSyntax("Invalid redirect path")
    validate_query(parsed)
    return parsed, port


def canonical_url(parsed, port):
    hostname = parsed.hostname.lower()
    if ":" in hostname:
        hostname = f"[{hostname}]"
    if port != DEFAULT_PORTS[parsed.scheme]:
        hostname += f":{port}"
    return urlunsplit((parsed.scheme, hostname, parsed.path or "/", parsed.query, ""))


def normalize_url(url):
    return canonical_url(*validate_destination(url))


def normalize_same_host(
    hostname, url, *, https_only=False, allow_query=True, allow_fragment=True
):
    parsed, port = validate_destination(url)
    if (
        parsed.hostname != hostname
        or port != DEFAULT_PORTS[parsed.scheme]
        or (https_only and parsed.scheme != "https")
    ):
        raise ScopeBlocked(
            "Redirect outside the selected hostname or allowed scheme/port"
        )
    if (not allow_query and parsed.query) or (not allow_fragment and parsed.fragment):
        raise ScopeBlocked("Outside document scope")
    return canonical_url(parsed, port)


def resolve_location(url, location):
    if not safe_url_text(location):
        raise ValueError("Missing or invalid redirect Location")
    return urljoin(url, location)


def display_url(url):
    """Keep display semantics: strip credentials/fragment, redact query values."""
    try:
        parsed = urlsplit(url)
        hostname = parsed.hostname or ""
        if ":" in hostname:
            hostname = f"[{hostname}]"
        if parsed.port is not None:
            hostname += f":{parsed.port}"
        return urlunsplit(
            (
                parsed.scheme,
                hostname,
                parsed.path or "/",
                "REDACTED" if parsed.query else "",
                "",
            )
        )
    except (ValueError, TypeError):
        return "Invalid destination"


def validate_provider_page_url(hostname, url):
    """VirusTotal receives the original URL, never DNS-resolves the submitted URL locally."""
    parsed, port = validate_destination(url)
    if (
        parsed.hostname != hostname
        or port != DEFAULT_PORTS[parsed.scheme]
        or parsed.query
        or parsed.fragment
        or "?" in url
        or "#" in url
    ):
        raise ValueError("Invalid provider page URL")
    return url
