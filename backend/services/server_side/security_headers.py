from datetime import datetime, timezone
from urllib.parse import urlsplit

from services.server_side.cookie_security import get_cookie_security
from services.server_side.response_insights import analyze_response_insights
from services.server_side.cache import (
    CACHE_TTL,
    get_cached_result,
    set_cached_result
)
from services.server_side.https_redirects import (
    REDIRECT_CODES,
    get_https_redirects,
    display_url
)
from services.server_side.header_analysis import (
    analyze_headers,
    summarize_headers
)


def classify_response_access(response):
    if response is None:
        return (
            "Unavailable",
            "HTTPS response unavailable. "
            "Header and cookie analysis could not be performed."
        )

    status = response["http_status"]
    headers = response["headers"]

    if any(
        value.strip().lower() == "challenge"
        for value in headers.get("cf-mitigated", [])
    ):
        return (
            "Challenge detected",
            "The response contains a Cloudflare challenge indicator. "
            "The normal page was not available for header and cookie analysis."
        )

    restricted_responses = {
        401: (
            "Authentication required",
            "HTTP 401: the requested page requires authentication."
        ),
        403: (
            "Access forbidden",
            "HTTP 403: access was refused. Access controls or automated "
            "request filtering may be involved; the cause is not confirmed."
        ),
        404: (
            "Page not found",
            "HTTP 404: the requested page was not found."
        ),
        407: (
            "Proxy authentication required",
            "HTTP 407: a proxy requires authentication."
        ),
        429: (
            "Rate limited",
            "HTTP 429: the server is limiting requests. Try again later."
        ),
        451: (
            "Access restricted",
            "HTTP 451: the server reports that access is restricted "
            "for legal reasons."
        ),
        503: (
            "Service unavailable",
            "HTTP 503: the service is unavailable. This does not "
            "by itself establish bot protection."
        )
    }

    if status in restricted_responses:
        label, warning = restricted_responses[status]
        return (
            label,
            warning + " Header and cookie analysis of the normal page "
            "could not be performed."
        )

    if status >= 400:
        return (
            "HTTP error response",
            f"HTTP {status}: the normal page was not available for "
            "header and cookie analysis."
        )

    return "Response received", None


def _fetch_security_headers(domain, path="/"):
    result = {
        "domain": domain,
        "url": f"https://{domain}{path}",
        "requested_path": path,
        "source": "HTTP response",
        "checked_at": datetime.now(timezone.utc).isoformat()
    }

    redirect_security, response = get_https_redirects(domain, path)

    access_status, access_warning = classify_response_access(response)

    result.update({
        "url": display_url(response["url"]) if response else result["url"],
        "http_status": response["http_status"] if response else None,
        "connected_ip": response["connected_ip"] if response else None,
        "is_redirect": (
            response["http_status"] in REDIRECT_CODES
            if response else False
        ),
        "https_redirects": redirect_security,
        "access_status": access_status,
        "response_insights": analyze_response_insights(response)
    })

    if access_warning is not None:
        return {
            **result,
            "status": "partial",
            "security_headers": None,
            "summary": None,
            "cookie_security": None,
            "analysis_warning": access_warning
        }

    headers = response["headers"]
    parsed_url = urlsplit(response["url"])
    response_hostname = parsed_url.hostname
    request_path = parsed_url.path or "/"

    security_headers = analyze_headers(headers)
    summary = summarize_headers(security_headers)
    cookie_security = get_cookie_security(
        headers,
        response_hostname,
        request_path
    )

    complete = (
        redirect_security["https"]["completed"]
        and not redirect_security["https"]["downgrade"]
    )

    return {
        **result,
        "status": "ok" if complete else "partial",
        "access_status": (
            access_status if complete else "Last reachable response"
        ),
        "security_headers": security_headers,
        "summary": summary,
        "cookie_security": cookie_security,
        "analysis_warning": (
            None
            if complete
            else (
                "Analysis describes the last reachable HTTPS "
                "response, not necessarily the final destination."
            )
        )
    }


def get_security_headers(
    domain: str,
    refresh: bool = False,
    path: str = "/"
):
    domain = domain.lower().strip().rstrip(".")

    cache_key = (
        "server-side-v4",
        domain,
        path
    )

    if not refresh:
        cached = get_cached_result(cache_key)

        if cached is not None:
            return {
                **cached,
                "cached": True,
                "cache_ttl": CACHE_TTL
            }

    result = _fetch_security_headers(domain, path)

    if result.get("status") == "ok":
        set_cached_result(cache_key, result)

    return {
        **result,
        "cached": False,
        "cache_ttl": CACHE_TTL
    }
