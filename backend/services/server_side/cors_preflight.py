"""Optional header-only OPTIONS observations for a selected initial URL."""

import http.client
import re
import ssl
from datetime import datetime, timezone

from schemas.api import APIStatus as S
from services.common.deadline import SERVER_ANALYSIS_SECONDS, within_deadline
from services.common.http_client import open_response
from services.common.network import DestinationBlocked
from services.common.outcomes import Failure, ServiceReport
from services.common.web_target import display_url
from services.server_side.cache import CACHE, CACHE_TTL
from services.server_side.cors_analysis import (
    TEST_ORIGINS,
    analyze_probe,
    build_target,
    display_values,
)

ORIGIN = TEST_ORIGINS[0]
METHOD = "PUT"  # advertised only; never sent
REQUEST_HEADER = "content-type"
OBSERVED = {
    "allow",
    "access-control-allow-origin",
    "access-control-allow-credentials",
    "access-control-allow-methods",
    "access-control-allow-headers",
    "access-control-max-age",
    "vary",
    "cf-mitigated",
}
TOKEN = re.compile(r"[!#$%&'*+.^_`|~0-9A-Za-z-]+")


def fetch_options(url, preflight):
    headers = {"Accept": "*/*"}
    if preflight:
        headers.update(
            {
                "Origin": ORIGIN,
                "Access-Control-Request-Method": METHOD,
                "Access-Control-Request-Headers": REQUEST_HEADER,
            }
        )
    with open_response(url, method="OPTIONS", headers=headers) as (response, _):
        observed = {}
        for name, value in response.getheaders():
            name = name.lower()
            if name in OBSERVED:
                observed.setdefault(name, []).append(value.strip())
        return {"http_status": response.status, "headers": observed}


def tokens(headers, name):
    items = [
        v.strip()
        for field in headers.get(name, [])
        for v in field.split(",")
        if v.strip()
    ]
    return None if any(not TOKEN.fullmatch(value) for value in items) else items


def analyze_options(response, preflight=False):
    status, headers = response["http_status"], response["headers"]
    result = {
        "kind": "preflight" if preflight else "options",
        "http_status": status,
        "status": "incomplete",
        "decision": "inconclusive",
        "error": None,
        "credentials_sample_allowed": None,
        "headers": {
            name: display_values(values)
            for name, values in headers.items()
            if name in OBSERVED - {"cf-mitigated"}
        },
    }
    if any(v.lower() == "challenge" for v in headers.get("cf-mitigated", [])):
        result["error"] = "Challenge response received"
        status = S.RATE_LIMITED if status == 429 else S.BLOCKED
        return ServiceReport(result, failure=Failure(status, status.value.upper()))
    elif status in {405, 501}:
        result.update(status="ok", decision="options_not_supported")
    elif not 200 <= status < 300:
        result["error"] = f"HTTP {status}; no redirects followed or allowance inferred"
    elif not preflight:
        result.update(status="ok", decision="options_received")
    else:
        origin = analyze_probe(ORIGIN, response)
        methods = tokens(headers, "access-control-allow-methods")
        allowed_headers = tokens(headers, "access-control-allow-headers")
        if (
            methods is None
            or allowed_headers is None
            or origin["origin_policy"] == "invalid"
        ):
            result["error"] = "Malformed or ambiguous CORS response headers"
            return result
        header_names = {h.lower() for h in allowed_headers}
        method_explicit, header_explicit = (
            METHOD in methods,
            REQUEST_HEADER in header_names,
        )
        matches = origin["origin_policy"] in {"reflected", "wildcard"}
        allowed = (
            matches
            and (method_explicit or "*" in methods)
            and (header_explicit or "*" in header_names)
        )
        credentialed = (
            origin["origin_policy"] == "reflected"
            and origin["credentials_advertised"]
            and method_explicit
            and header_explicit
        )
        result.update(
            status="ok",
            decision="sample_allowed" if allowed else "sample_not_allowed",
            credentials_sample_allowed=credentialed,
        )
    return result


def run_probe(url, preflight):
    status = S.UNAVAILABLE
    try:
        return analyze_options(fetch_options(url, preflight), preflight)
    except DestinationBlocked:
        error = "Destination blocked by the public IP policy"
        status = S.BLOCKED
    except ssl.SSLError:
        error = "TLS connection or certificate verification failed"
    except (OSError, http.client.HTTPException, ValueError, UnicodeError):
        error = "Unable to retrieve OPTIONS response"
    return ServiceReport(
        {
            "kind": "preflight" if preflight else "options",
            "http_status": None,
            "status": "incomplete",
            "decision": "inconclusive",
            "headers": {},
            "credentials_sample_allowed": None,
            "error": error,
        },
        failure=Failure(status, status.value.upper()),
    )


@within_deadline(SERVER_ANALYSIS_SECONDS)
def _run(url):
    options = run_probe(url, False)
    probes = [options]
    # Do not continue after transport errors, redirects, blocking or throttling.
    if options["status"] == "ok":
        probes.append(run_probe(url, True))
    complete = len(probes) == 2 and all(p["status"] == "ok" for p in probes)
    return {
        "target": display_url(url),
        "status": "ok" if complete else "partial",
        "checked_at": datetime.now(timezone.utc).isoformat(),
        "origin": ORIGIN,
        "requested_method": METHOD,
        "requested_header": REQUEST_HEADER,
        "probes": probes,
    }


def get_cors_preflight(domain, path="/", scheme="https", refresh=False):
    url = build_target(domain, path, scheme)
    result = CACHE.get_or_fetch(
        ("cors-preflight-v1", url), lambda: _run(url), refresh=refresh
    )
    return {**result, "cache_ttl": CACHE_TTL}
