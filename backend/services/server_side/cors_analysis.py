"""Bounded, header-only CORS observations for one explicitly selected URL."""

import http.client
import re
import ssl
from datetime import datetime, timezone
from urllib.parse import urlsplit

from schemas.api import APIStatus as S
from services.common.deadline import (
    SERVER_ANALYSIS_SECONDS,
    DeadlineExceeded,
    within_deadline,
)
from services.common.http_client import open_response
from services.common.network import DestinationBlocked
from services.common.outcomes import Failure, ServiceReport
from services.common.redirects import (
    MAX_REDIRECTS,
    REDIRECT_CODES,
    RedirectLimit,
    RedirectLoop,
    RedirectTrail,
)
from services.common.web_target import (
    build_page_target,
    display_url,
    normalize_same_host,
    resolve_location,
)
from services.server_side.cache import CACHE, CACHE_TTL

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
    return build_page_target(domain, path, scheme)


def normalize_cors_url(hostname, url):
    return normalize_same_host(hostname, url)


def redirect_target(hostname, url, location):
    return normalize_cors_url(hostname, resolve_location(url, location))


def fetch_cors_response(url, origin):
    """Fetch one hop with pinned connections; never read the response body."""
    if origin not in TEST_ORIGINS:
        raise ValueError("Unsupported CORS test origin")
    with open_response(url, headers={"Accept": "text/html", "Origin": origin}) as (
        response,
        _,
    ):
        headers = {}
        for name, value in response.getheaders():
            name = name.lower()
            if name in OBSERVED_HEADERS:
                headers.setdefault(name, []).append(value.strip())
        return {"http_status": response.status, "headers": headers}


def display_values(values):
    # Bound untrusted response header data returned to the frontend.
    return [re.sub(r"[\x00-\x1f\x7f]", " ", value)[:200] for value in values[:3]]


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
        value.lower() == "challenge" for value in headers.get("cf-mitigated", [])
    )
    if challenge or not 200 <= status < 300:
        failure = (
            S.RATE_LIMITED
            if status == 429
            else S.BLOCKED
            if challenge or status in {401, 403, 407, 451}
            else S.UNAVAILABLE
        )
        message = (
            "Challenge response received"
            if challenge
            else f"HTTP {status}; non-success responses are not assessed"
        )
        return incomplete_probe(origin, status, message, failure)

    if not allow_origins:
        policy = "not_observed"
    elif len(allow_origins) != 1 or "," in allow_origins[0] or not allow_origins[0]:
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
        findings.append(
            {
                "code": code,
                "severity": severity,
                "title": title,
                "detail": detail,
            }
        )

    if any(p.get("https_downgrade") for p in probes):
        add(
            "https_downgrade",
            "warning",
            "HTTPS-to-HTTP redirect observed",
            "A redirect to unencrypted HTTP was advertised within the "
            "selected hostname. No credentials or cookies were sent.",
        )

    if len(observations) == len(TEST_ORIGINS) and not same_final_url:
        add(
            "different_final_urls",
            "info",
            "Test origins reached different final URLs",
            "The responses were assessed individually. A shared-resource "
            "origin reflection or Vary comparison cannot be established.",
        )

    reflected = [p for p in observations if p["origin_policy"] == "reflected"]
    credentialed = [p for p in reflected if p["credentials_advertised"]]
    if same_final_url and len(credentialed) == len(TEST_ORIGINS):
        add(
            "credentialed_reflection",
            "warning",
            "Both sampled origins reflected with credentials enabled",
            "Review the allowed-origin policy. These observations do not "
            "establish access to authenticated or sensitive response data.",
        )
    elif credentialed:
        add(
            "single_credentialed_reflection",
            "warning",
            "Credentialed allowance for a sampled origin",
            "At least one sampled origin was explicitly allowed with credentials. "
            "The full policy and browser credential behavior are not established.",
        )
    elif same_final_url and len(reflected) == len(TEST_ORIGINS):
        add(
            "origin_reflection",
            "info",
            "Both sampled origins reflected",
            "Cross-origin reads without credentials appear permitted for "
            "these samples. Review whether the resource is public.",
        )
    elif reflected:
        add(
            "sample_reflection",
            "info",
            "A sampled origin was allowed",
            "This is an observed response policy, not proof that every origin is allowed.",
        )

    if any(p["origin_policy"] == "wildcard" for p in observations):
        add(
            "wildcard",
            "info",
            "Wildcard origin observed",
            "A wildcard allows non-credentialed CORS reads. Public resources "
            "may intentionally use it.",
        )

    if any(
        p["origin_policy"] == "wildcard" and p["credentials_advertised"]
        for p in observations
    ):
        add(
            "wildcard_credentials",
            "warning",
            "Wildcard combined with credentials",
            "This combination is not accepted for credentialed CORS reads "
            "by browsers; it is not evidence of credential theft.",
        )

    if any(p["origin_policy"] == "invalid" for p in observations):
        add(
            "invalid_origin_header",
            "warning",
            "Invalid or ambiguous allow-origin header",
            "An empty value, multiple fields or a comma-separated origin list "
            "does not grant a valid CORS origin allowance.",
        )

    if any(p["origin_policy"] == "null" for p in observations):
        add(
            "null_origin_header",
            "info",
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
                "vary_origin_missing",
                "warning",
                "Vary: Origin not observed consistently",
                "The allow-origin responses differed between samples. Review "
                "cache configuration; cache behavior has not been tested.",
            )

    return findings


def incomplete_probe(origin, http_status, error, status=S.UNAVAILABLE):
    return ServiceReport(
        {
            "origin": origin,
            "http_status": http_status,
            "status": "incomplete",
            "origin_policy": None,
            "credentials_advertised": None,
            "vary_origin": None,
            "allow_origin": [],
            "allow_credentials": [],
            "error": error,
        },
        failure=Failure(status, status.value.upper()),
    )


@within_deadline(SERVER_ANALYSIS_SECONDS)
def trace_probe(url, origin):
    """Follow at most MAX_REDIRECTS same-host hops for one test origin."""
    hostname = urlsplit(url).hostname
    current = normalize_cors_url(hostname, url)
    chain = []
    trail = RedirectTrail(current, MAX_REDIRECTS)
    downgrade = False
    terminal_url = None
    last_status = None
    probe = None
    error = "Unable to retrieve CORS response"
    failure = S.UNAVAILABLE

    for _ in trail:
        try:
            # Resolves and validates all DNS answers at each hop.
            response = fetch_cors_response(current, origin)
        except DestinationBlocked:
            failure = S.BLOCKED
            error = "Destination blocked by the public IP policy"
            break
        except DeadlineExceeded:
            error = "CORS analysis time budget reached"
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
            value.lower() == "challenge" for value in headers.get("cf-mitigated", [])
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
            failure = S.BLOCKED
            error = f"Redirect blocked: {exc.reason}"
            break
        except (ValueError, TypeError):
            error = "Invalid redirect destination"
            break

        hop["redirect_to"] = display_url(next_url)
        if urlsplit(current).scheme == "https" and urlsplit(next_url).scheme == "http":
            downgrade = True

        try:
            current = trail.advance(next_url)
        except RedirectLimit:
            error = f"Maximum redirect limit reached ({MAX_REDIRECTS})"
            break
        except RedirectLoop:
            error = "Redirect loop detected"
            break
    else:
        error = "Maximum redirect limit reached"

    if probe is None:
        probe = incomplete_probe(origin, last_status, error, failure)

    probe.update(
        {
            "final_url": display_url(terminal_url) if terminal_url else None,
            "last_url": chain[-1]["url"] if chain else None,
            "redirect_count": max(0, len(chain) - 1),
            "redirects_observed": sum(
                hop["http_status"] in REDIRECT_CODES for hop in chain
            ),
            "redirect_chain": chain,
            "https_downgrade": downgrade,
        }
    )
    # Return the unredacted canonical URL internally only, to compare
    # resources without leaking query parameters into the report.
    return probe, terminal_url


@within_deadline(SERVER_ANALYSIS_SECONDS)
def _run_cors_analysis(url):
    probes = []
    final_urls = []

    for origin in TEST_ORIGINS:
        probe, final_url = trace_probe(url, origin)
        probes.append(probe)
        final_urls.append(final_url)
        if probe["status"] != "ok":
            break

    complete = len(probes) == len(TEST_ORIGINS) and all(
        probe["status"] == "ok" for probe in probes
    )
    same_final_url = final_urls[0] == final_urls[1] if complete else None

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

    result = CACHE.get_or_fetch(
        cache_key, lambda: _run_cors_analysis(url), refresh=refresh
    )
    return {**result, "cache_ttl": CACHE_TTL}
