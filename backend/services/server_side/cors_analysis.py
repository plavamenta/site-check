"""Bounded, header-only CORS observations for one explicitly selected URL."""

import http.client
import re
import ssl
from datetime import datetime, timezone
from urllib.parse import urljoin, urlsplit, urlunsplit

from services.common.domains import DOMAIN_PATTERN
from services.server_side.cache import (
    CACHE_TTL,
    get_cached_result,
    set_cached_result,
)
from services.server_side.document_connection import connect_document
from services.server_side.http_client import (
    DEFAULT_PORTS,
    DestinationBlocked,
    PublicHTTPConnection,
    PublicHTTPSConnection,
    resolve_public_addresses,
    validate_destination,
)
from services.server_side.https_redirects import (
    MAX_REDIRECTS,
    REDIRECT_CODES,
    display_url,
)


TEST_ORIGINS = (
    "https://sitecheck-a.invalid",
    "https://sitecheck-b.invalid",
)

OBSERVED_HEADERS = {
    "access-control-allow-origin",
    "access-control-allow-credentials",
    "vary",
    "cf-mitigated",
    "location",
}


def build_target(domain, path, scheme):
    """Keep the same initial URL restrictions as the Server-Side tab."""
    if (
        not DOMAIN_PATTERN.fullmatch(domain)
        or scheme not in {"http", "https"}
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
        raise ValueError("Invalid or unsupported CORS target URL")
    return f"{scheme}://{domain}{path}"


def normalize_cors_url(hostname, url):
    """Permit only the selected hostname and the default HTTP/HTTPS ports."""
    parsed, port = validate_destination(url)

    if (
        parsed.hostname != hostname
        or port != DEFAULT_PORTS[parsed.scheme]
    ):
        raise DestinationBlocked(
            "Redirect outside the selected hostname or default port"
        )

    path = parsed.path or "/"
    if (
        len(path) > 2048
        or not path.startswith("/")
        or path.startswith("//")
        or not path.isascii()
        or any(char.isspace() for char in path)
        or re.search(r"%(?![0-9a-fA-F]{2})", path)
    ):
        raise ValueError("Invalid redirect path")

    return urlunsplit((parsed.scheme, hostname, path, parsed.query, ""))


def redirect_target(hostname, url, location):
    if (
        not location
        or len(location) > 4096
        or not location.isascii()
        or "\\" in location
        or any(ord(char) <= 32 or ord(char) == 127 for char in location)
    ):
        raise ValueError("Missing or invalid redirect Location")

    return normalize_cors_url(hostname, urljoin(url, location))


def fetch_cors_response(url, origin):
    """Fetch one hop with pinned connections; never read the response body."""
    if origin not in TEST_ORIGINS:
        raise ValueError("Unsupported CORS test origin")

    parsed, port = validate_destination(url)
    addresses = resolve_public_addresses(parsed.hostname, port)

    connection_class = (
        PublicHTTPSConnection if parsed.scheme == "https"
        else PublicHTTPConnection
    )
    connection = connect_document(
        connection_class, parsed.hostname, addresses, port
    )

    path = parsed.path or "/"
    if parsed.query:
        path += "?" + parsed.query

    try:
        connection.request(
            "GET",
            path,
            headers={
                "User-Agent": "SiteCheck/1.0",
                "Accept": "text/html",
                "Origin": origin,
                "Connection": "close",
            },
        )
        response = connection.getresponse()
        headers = {}
        for name, value in response.getheaders():
            name = name.lower()
            if name in OBSERVED_HEADERS:
                headers.setdefault(name, []).append(value.strip())

        return {
            "http_status": response.status,
            "headers": headers,
        }
    finally:
        connection.close()


def display_values(values):
    # Bound untrusted response header data returned to the frontend.
    return [
        re.sub(r"[\x00-\x1f\x7f]", " ", value)[:200]
        for value in values[:3]
    ]


def analyze_probe(origin, response):
    headers = response["headers"]
    status = response["http_status"]
    allow_origins = headers.get("access-control-allow-origin", [])
    allow_credentials = headers.get("access-control-allow-credentials", [])
    vary = {
        token.strip().lower()
        for value in headers.get("vary", [])
        for token in value.split(",")
    }

    challenge = any(
        value.lower() == "challenge"
        for value in headers.get("cf-mitigated", [])
    )
    if challenge or not 200 <= status < 300:
        return {
            "origin": origin,
            "http_status": status,
            "status": "incomplete",
            "origin_policy": None,
            "credentials_advertised": None,
            "vary_origin": None,
            "allow_origin": [],
            "allow_credentials": [],
            "error": (
                "Challenge response received" if challenge
                else f"HTTP {status}; non-success responses are not assessed"
            ),
        }

    if not allow_origins:
        policy = "not_observed"
    elif (
        len(allow_origins) != 1
        or "," in allow_origins[0]
        or not allow_origins[0]
    ):
        policy = "invalid"
    elif allow_origins[0] == "*":
        policy = "wildcard"
    elif allow_origins[0] == origin:
        policy = "reflected"
    elif allow_origins[0] == "null":
        policy = "null"
    else:
        policy = "different"

    # The Fetch standard requires a single, case-sensitive "true" value.
    credentials = allow_credentials == ["true"]

    return {
        "origin": origin,
        "http_status": status,
        "status": "ok",
        "origin_policy": policy,
        "credentials_advertised": credentials,
        "vary_origin": "origin" in vary or "*" in vary,
        "allow_origin": display_values(allow_origins),
        "allow_credentials": display_values(allow_credentials),
        "error": None,
    }


def build_findings(probes, same_final_url=False):
    observations = [p for p in probes if p["status"] == "ok"]
    findings = []

    def add(code, severity, title, detail):
        findings.append({
            "code": code,
            "severity": severity,
            "title": title,
            "detail": detail,
        })

    if any(p.get("https_downgrade") for p in probes):
        add(
            "https_downgrade", "warning",
            "HTTPS-to-HTTP redirect observed",
            "A redirect to unencrypted HTTP was advertised within the "
            "selected hostname. No credentials or cookies were sent.",
        )

    if len(observations) == len(TEST_ORIGINS) and not same_final_url:
        add(
            "different_final_urls", "info",
            "Test origins reached different final URLs",
            "The responses were assessed individually. A shared-resource "
            "origin reflection or Vary comparison cannot be established.",
        )

    reflected = [p for p in observations if p["origin_policy"] == "reflected"]
    credentialed = [p for p in reflected if p["credentials_advertised"]]
    if same_final_url and len(credentialed) == len(TEST_ORIGINS):
        add(
            "credentialed_reflection", "warning",
            "Both sampled origins reflected with credentials enabled",
            "Review the allowed-origin policy. These observations do not "
            "establish access to authenticated or sensitive response data.",
        )
    elif credentialed:
        add(
            "single_credentialed_reflection", "warning",
            "Credentialed allowance for a sampled origin",
            "At least one sampled origin was explicitly allowed with credentials. "
            "The full policy and browser credential behavior are not established.",
        )
    elif same_final_url and len(reflected) == len(TEST_ORIGINS):
        add(
            "origin_reflection", "info",
            "Both sampled origins reflected",
            "Cross-origin reads without credentials appear permitted for "
            "these samples. Review whether the resource is public.",
        )
    elif reflected:
        add(
            "sample_reflection", "info",
            "A sampled origin was allowed",
            "This is an observed response policy, not proof that every origin is allowed.",
        )

    if any(p["origin_policy"] == "wildcard" for p in observations):
        add(
            "wildcard", "info", "Wildcard origin observed",
            "A wildcard allows non-credentialed CORS reads. Public resources "
            "may intentionally use it.",
        )

    if any(
        p["origin_policy"] == "wildcard" and p["credentials_advertised"]
        for p in observations
    ):
        add(
            "wildcard_credentials", "warning",
            "Wildcard combined with credentials",
            "This combination is not accepted for credentialed CORS reads "
            "by browsers; it is not evidence of credential theft.",
        )

    if any(p["origin_policy"] == "invalid" for p in observations):
        add(
            "invalid_origin_header", "warning",
            "Invalid or ambiguous allow-origin header",
            "An empty value, multiple fields or a comma-separated origin list "
            "does not grant a valid CORS origin allowance.",
        )

    if any(p["origin_policy"] == "null" for p in observations):
        add(
            "null_origin_header", "info",
            "Null origin allowance advertised",
            "The response contains a null-origin value. Null-origin requests "
            "were not tested.",
        )

    # A varying ACAO value can require Vary: Origin for shared caches.
    if same_final_url and len(observations) == len(TEST_ORIGINS) and reflected:
        first, second = observations
        if first["allow_origin"] != second["allow_origin"] and any(
            not p["vary_origin"] for p in observations
        ):
            add(
                "vary_origin_missing", "warning",
                "Vary: Origin not observed consistently",
                "The allow-origin responses differed between samples. Review "
                "cache configuration; cache behavior has not been tested.",
            )

    return findings


def incomplete_probe(origin, http_status, error):
    return {
        "origin": origin,
        "http_status": http_status,
        "status": "incomplete",
        "origin_policy": None,
        "credentials_advertised": None,
        "vary_origin": None,
        "allow_origin": [],
        "allow_credentials": [],
        "error": error,
    }


def trace_probe(url, origin):
    """Follow at most MAX_REDIRECTS same-host hops for one test origin."""
    hostname = urlsplit(url).hostname
    current = normalize_cors_url(hostname, url)
    chain = []
    visited = set()
    downgrade = False
    terminal_url = None
    last_status = None
    probe = None
    error = "Unable to retrieve CORS response"

    for index in range(MAX_REDIRECTS + 1):
        visited.add(current)

        try:
            # Resolves and validates all DNS answers at each hop.
            response = fetch_cors_response(current, origin)
        except DestinationBlocked:
            error = "Destination blocked by the public IP policy"
            break
        except ssl.SSLError:
            error = "TLS connection or certificate verification failed"
            break
        except (OSError, http.client.HTTPException, UnicodeError, ValueError):
            error = "Unable to retrieve CORS response"
            break

        last_status = response["http_status"]
        headers = response["headers"]
        hop = {
            "url": display_url(current),
            "http_status": last_status,
            "redirect_to": None,
        }
        chain.append(hop)

        challenge = any(
            value.lower() == "challenge"
            for value in headers.get("cf-mitigated", [])
        )

        if challenge or last_status not in REDIRECT_CODES:
            if last_status not in REDIRECT_CODES:
                terminal_url = current
            probe = analyze_probe(origin, response)
            break

        locations = headers.get("location", [])
        if len(locations) != 1 or not locations[0]:
            error = "Missing or ambiguous redirect Location header"
            break

        try:
            next_url = redirect_target(hostname, current, locations[0])
        except DestinationBlocked as exc:
            error = f"Redirect blocked: {exc.reason}"
            break
        except (ValueError, TypeError):
            error = "Invalid redirect destination"
            break

        hop["redirect_to"] = display_url(next_url)
        if urlsplit(current).scheme == "https" and urlsplit(next_url).scheme == "http":
            downgrade = True

        if index == MAX_REDIRECTS:
            error = f"Maximum redirect limit reached ({MAX_REDIRECTS})"
            break

        if next_url in visited:
            error = "Redirect loop detected"
            break

        current = next_url
    else:
        error = "Maximum redirect limit reached"

    if probe is None:
        probe = incomplete_probe(origin, last_status, error)

    probe.update({
        "final_url": display_url(terminal_url) if terminal_url else None,
        "last_url": chain[-1]["url"] if chain else None,
        "redirect_count": max(0, len(chain) - 1),
        "redirects_observed": sum(
            hop["http_status"] in REDIRECT_CODES for hop in chain
        ),
        "redirect_chain": chain,
        "https_downgrade": downgrade,
    })
    # Return the unredacted canonical URL internally only, to compare
    # resources without leaking query parameters into the report.
    return probe, terminal_url


def _run_cors_analysis(url):
    probes = []
    final_urls = []

    for origin in TEST_ORIGINS:
        probe, final_url = trace_probe(url, origin)
        probes.append(probe)
        final_urls.append(final_url)
        if probe["status"] != "ok":
            break

    complete = (
        len(probes) == len(TEST_ORIGINS)
        and all(probe["status"] == "ok" for probe in probes)
    )
    same_final_url = (
        final_urls[0] == final_urls[1]
        if complete
        else None
    )

    return {
        "target": display_url(url),
        "status": "ok" if complete else "partial",
        "checked_at": datetime.now(timezone.utc).isoformat(),
        "probes": probes,
        "findings": build_findings(probes, same_final_url),
        "expected_probes": len(TEST_ORIGINS),
        "max_redirects": MAX_REDIRECTS,
        "same_final_url": same_final_url,
    }


def get_cors_analysis(domain, path="/", scheme="https", refresh=False):
    url = build_target(domain, path, scheme)
    cache_key = ("cors-v2", url)

    if not refresh:
        cached = get_cached_result(cache_key)
        if cached is not None:
            return {**cached, "cached": True, "cache_ttl": CACHE_TTL}

    result = _run_cors_analysis(url)

    if result["status"] == "ok":
        set_cached_result(cache_key, result)

    return {**result, "cached": False, "cache_ttl": CACHE_TTL}
