from datetime import datetime, timezone
from urllib.parse import urlsplit

from schemas.api import APIStatus as S
from services.common.outcomes import Failure, ServiceReport
from services.common.web_target import build_page_target
from services.server_side.blocked_response import describe_blocked_response
from services.server_side.cache import CACHE, CACHE_TTL
from services.server_side.cookie_security import get_cookie_security
from services.server_side.header_analysis import analyze_headers, summarize_headers
from services.server_side.https_redirects import (
    REDIRECT_CODES,
    display_url,
    get_https_redirects,
)
from services.server_side.response_insights import analyze_response_insights
from services.server_side.response_policies import analyze_response_policies


def is_challenge(response):
    return response is not None and any(
        value.strip().lower() == "challenge"
        for value in response["headers"].get("cf-mitigated", [])
    )


def classify_response_access(response, scheme="https"):
    if response is None:
        return (
            "Unavailable",
            f"{scheme.upper()} response unavailable. "
            "Header and cookie analysis could not be performed.",
        )

    status = response["http_status"]
    if is_challenge(response):
        return (
            "Challenge detected",
            "The response contains a Cloudflare challenge indicator. "
            "The normal page was not available for header and cookie analysis.",
        )

    restricted_responses = {
        401: (
            "Authentication required",
            "HTTP 401: the requested page requires authentication.",
        ),
        403: (
            "Access forbidden",
            "HTTP 403: access was refused. Access controls or automated "
            "request filtering may be involved; the cause is not confirmed.",
        ),
        404: ("Page not found", "HTTP 404: the requested page was not found."),
        407: (
            "Proxy authentication required",
            "HTTP 407: a proxy requires authentication.",
        ),
        429: (
            "Rate limited",
            "HTTP 429: the server is limiting requests. Try again later.",
        ),
        451: (
            "Access restricted",
            "HTTP 451: the server reports that access is restricted for legal reasons.",
        ),
        503: (
            "Service unavailable",
            "HTTP 503: the service is unavailable. This does not "
            "by itself establish bot protection.",
        ),
    }

    if status in restricted_responses:
        label, warning = restricted_responses[status]
        return (
            label,
            warning + " Header and cookie analysis of the normal page "
            "could not be performed.",
        )

    if status >= 400:
        return (
            "HTTP error response",
            f"HTTP {status}: the normal page was not available for "
            "header and cookie analysis.",
        )

    return "Response received", None


def _fetch_security_headers(domain, path="/", scheme="https"):
    result = {
        "domain": domain,
        "url": f"{scheme}://{domain}{path}",
        "requested_url": f"{scheme}://{domain}{path}",
        "requested_scheme": scheme,
        "requested_path": path,
        "source": "HTTP response",
        "checked_at": datetime.now(timezone.utc).isoformat(),
    }

    redirect_security, response = get_https_redirects(domain, path, scheme=scheme)

    access_status, access_warning = classify_response_access(response, scheme)

    if (
        response is None
        and scheme == "https"
        and redirect_security.get("http_available")
    ):
        access_warning += " The HTTP entry returned a response; select an HTTP URL to inspect it separately."

    result.update(
        {
            "response_scheme": urlsplit(response["url"]).scheme if response else None,
            "url": display_url(response["url"]) if response else result["url"],
            "http_status": response["http_status"] if response else None,
            "connected_ip": response["connected_ip"] if response else None,
            "is_redirect": (
                response["http_status"] in REDIRECT_CODES if response else False
            ),
            "https_redirects": redirect_security,
            "access_status": access_status,
            "response_insights": analyze_response_insights(response),
        }
    )

    if access_warning is not None:
        http_status = result["http_status"]
        failure = (
            S.RATE_LIMITED
            if http_status == 429
            else S.BLOCKED
            if http_status in {401, 403, 407, 451} or is_challenge(response)
            else S.UNAVAILABLE
        )
        selected = redirect_security.get(scheme, {})
        transport_failure = (
            getattr(selected, "failure", None) if response is None else None
        )
        return ServiceReport(
            {
                **result,
                "status": "partial",
                "security_headers": None,
                "blocked_response_headers": describe_blocked_response(
                    response, result["url"]
                ),
                "response_policies": None,
                "summary": None,
                "cookie_security": None,
                "analysis_warning": access_warning,
            },
            failure=transport_failure or Failure(failure, failure.value.upper()),
        )

    headers = response["headers"]
    parsed_url = urlsplit(response["url"])
    response_hostname = parsed_url.hostname
    request_path = parsed_url.path or "/"

    security_headers = analyze_headers(headers, https=parsed_url.scheme == "https")
    summary = summarize_headers(security_headers)
    cookie_security = get_cookie_security(
        headers, response_hostname, request_path, https=parsed_url.scheme == "https"
    )

    complete = (
        redirect_security[scheme]["completed"]
        and not redirect_security[scheme]["downgrade"]
    )

    return {
        **result,
        "status": "ok" if complete else "partial",
        "access_status": (access_status if complete else "Last reachable response"),
        "security_headers": security_headers,
        "blocked_response_headers": None,
        "response_policies": analyze_response_policies(
            headers, https=parsed_url.scheme == "https"
        ),
        "summary": summary,
        "cookie_security": cookie_security,
        "analysis_warning": (
            None
            if complete
            else (
                "Analysis describes the last reachable response from the selected entry. "
                "The redirect chain was incomplete or downgraded."
            )
        ),
    }


def get_security_headers(
    domain: str, refresh: bool = False, path: str = "/", scheme: str = "https"
):
    domain = domain.lower().strip().rstrip(".")

    build_page_target(domain, path, scheme)

    cache_key = ("server-side-v8", scheme, domain, path)

    result = CACHE.get_or_fetch(
        cache_key,
        lambda: _fetch_security_headers(domain, path, scheme=scheme),
        refresh=refresh,
    )
    result["cache_ttl"] = CACHE_TTL
    return result
