from datetime import datetime, timezone
from urllib.parse import urlsplit

from services.server_side.cookie_security import get_cookie_security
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


# ==================== SECURITY RESPONSE COLLECTION ====================

def _fetch_security_headers(domain, path="/"):

    result = {
        "domain": domain,
        "url": f"https://{domain}{path}",
        "requested_path": path,
        "source": "HTTP response",
        "checked_at": datetime.now(
            timezone.utc
        ).isoformat()
    }

    redirect_security, response = (
        get_https_redirects(domain, path)
    )

    if response is None:

        return {
            **result,
            "status": "partial",
            "http_status": None,
            "connected_ip": None,
            "is_redirect": False,
            "security_headers": None,
            "summary": None,
            "cookie_security": None,
            "https_redirects": redirect_security,
            "analysis_warning": (
                "HTTPS response unavailable. "
                "Header and cookie analysis could not be performed."
            )
        }

    headers = response["headers"]

    parsed_url = urlsplit(response["url"])
    response_hostname = parsed_url.hostname
    request_path = parsed_url.path or "/"

    security_headers = analyze_headers(
        headers
    )

    summary = summarize_headers(
        security_headers
    )

    cookie_security = get_cookie_security(
        headers,
        response_hostname,
        request_path
    )

    return {
        **result,
        "url": display_url(response["url"]),
        "status": "ok",
        "http_status": response["http_status"],
        "connected_ip": response["connected_ip"],
        "is_redirect": response["http_status"] in REDIRECT_CODES,
        "security_headers": security_headers,
        "summary": summary,
        "cookie_security": cookie_security,
        "https_redirects": redirect_security,
        "analysis_warning": (
            None
            if (
                redirect_security["https"]["completed"]
                and not redirect_security["https"]["downgrade"]
                )
            else (
                "Analysis describes the last reachable HTTPS "
                "response, not necessarily the final destination."
            )
        )
    }

# ==================== CACHED SECURITY LOOKUP ====================

def get_security_headers(
    domain: str,
    refresh: bool = False,
    path: str = "/"
):

    domain = domain.lower().strip().rstrip(".")

    cache_key = (
        "web-security-v2",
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

    result = _fetch_security_headers(
        domain,
        path
    )

    if result.get("status") == "ok":

        set_cached_result(
            cache_key,
            result
        )

    return {
        **result,
        "cached": False,
        "cache_ttl": CACHE_TTL
    }
