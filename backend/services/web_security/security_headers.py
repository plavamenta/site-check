import re

from datetime import datetime, timezone


from services.web_security.cookie_security import (
    get_cookie_security
)

from services.web_security.cache import (
    get_cached_result,
    set_cached_result
)

from services.web_security.https_redirects import (
    get_https_redirects,
    display_url
)

from urllib.parse import urlsplit


# ==================== SECURITY HEADERS ====================

SECURITY_HEADERS = {
    "Content-Security-Policy": "Restricts permitted content sources.",
    "Strict-Transport-Security": "Enforces HTTPS connections.",
    "X-Frame-Options": "Restricts iframe embedding.",
    "X-Content-Type-Options": "Prevents MIME-type sniffing.",
    "Referrer-Policy": "Controls referrer information.",
    "Permissions-Policy": "Controls access to browser features."
}


# ==================== HEADER ANALYSIS ====================

def analyze_headers(headers):

    results = []

    csp = headers.get(
        "content-security-policy", []
    )

    frame_ancestors = any(
        re.search(
            r"(?:^|;)\s*frame-ancestors\s+"
            r"(?:'none'|'self')\s*(?:;|$)",
            policy,
            re.IGNORECASE
        )
        for policy in csp
    )

    for name, description in SECURITY_HEADERS.items():

        values = headers.get(name.lower(), [])

        value = ", ".join(values) if values else None

        status = "Present" if value else "Missing"

        # Content Security Policy

        if name == "Content-Security-Policy":

            if value:
                status = "Review required"

        # HTTP Strict Transport Security

        elif name == "Strict-Transport-Security":

            if value:

                match = re.search(
                    r"(?:^|;)\s*max-age\s*=\s*(\d+)\s*(?:;|$)",
                    value,
                    re.IGNORECASE
                )

                if (
                    len(values) != 1
                    or not match
                    or int(match.group(1)) == 0
                ):
                    status = "Review required"

        # Clickjacking Protection

        elif name == "X-Frame-Options":

            if not value and frame_ancestors:

                status = "Covered by CSP"

            elif value and value.upper().strip() not in (
                "DENY",
                "SAMEORIGIN"
            ):

                status = "Review required"

        # MIME-Type Protection

        elif name == "X-Content-Type-Options":

            if value and value.lower().strip() != "nosniff":

                status = "Review required"

        # Referrer Policy

        elif name == "Referrer-Policy":

            if value:

                if value.lower().strip() not in (
                    "no-referrer",
                    "same-origin",
                    "strict-origin",
                    "strict-origin-when-cross-origin"
                ):

                    status = "Review required"

        # Permissions Policy

        elif name == "Permissions-Policy":

            if value:

                status = "Review required"

        results.append({
            "name": name,
            "value": value,
            "status": status,
            "description": description
        })

    return results


# ==================== SECURITY SUMMARY ====================

def summarize_headers(security_headers):

    return {

        "present": sum(
            item["status"] == "Present"
            for item in security_headers
        ),

        "missing": sum(
            item["status"] == "Missing"
            for item in security_headers
        ),

        "review": sum(
            item["status"] == "Review required"
            for item in security_headers
        ),

        "covered": sum(
            item["status"] == "Covered by CSP"
            for item in security_headers
        )

    }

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

    response_hostname = urlsplit(
        response["url"]
    ).hostname

    request_path = urlsplit(
        response["url"]
    ).path or "/"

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
        "is_redirect": response["http_status"] in (
            301, 302, 303, 307, 308
        ),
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
                "cache_ttl": 1200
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
        "cache_ttl": 1200
    }