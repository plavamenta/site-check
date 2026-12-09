import http.client
import re

from datetime import datetime, timezone

from services.web_security.http_client import (
    resolve_public_addresses,
    PublicHTTPSConnection
)

from services.web_security.cookie_security import (
    get_cookie_security
)

from services.web_security.cache import (
    get_cached_result,
    set_cached_result
)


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


# ==================== SECURITY HEADERS LOOKUP ====================

def _fetch_security_headers(domain):

    result = {
        "domain": domain,
        "url": f"https://{domain}/",
        "source": "HTTP response",
        "checked_at": datetime.now(
            timezone.utc
        ).isoformat()
    }

    try:

        addresses = resolve_public_addresses(domain)

        for address in addresses[:3]:

            connection = PublicHTTPSConnection(
                domain,
                address
            )

            try:

                connection.request(
                    "GET",
                    "/",
                    headers={
                        "User-Agent": "SiteCheck/1.0",
                        "Accept": "text/html",
                        "Connection": "close"
                    }
                )

                response = connection.getresponse()

                headers = {}

                for name, value in response.getheaders():

                    headers.setdefault(
                        name.lower(), []
                    ).append(value)

                # Analyze security headers

                security_headers = analyze_headers(
                    headers
                )

                summary = summarize_headers(
                    security_headers
                )

                # Analyze cookies

                cookie_security = get_cookie_security(
                    headers,
                    domain
                )

                # Return combined results

                return {
                    **result,
                    "status": "ok",
                    "http_status": response.status,
                    "connected_ip": address,
                    "is_redirect": response.status in (
                        301, 302, 303, 307, 308
                    ),
                    "security_headers": security_headers,
                    "summary": summary,
                    "cookie_security": cookie_security
                }

            except (
                OSError,
                http.client.HTTPException
            ):

                continue

            finally:

                connection.close()

        return {
            **result,
            "status": "error",
            "error": "Unable to retrieve HTTPS response"
        }

    except (
        OSError,
        ValueError
    ):

        return {
            **result,
            "status": "error",
            "error": "Unable to resolve a permitted destination"
        }

# ==================== CACHED SECURITY LOOKUP ====================

def get_security_headers(
    domain: str,
    refresh: bool = False
):

    domain = domain.lower().strip().rstrip(".")

    cache_key = (
        "web-security",
        domain,
        "https",
        "/"
    )

    if not refresh:

        cached = get_cached_result(cache_key)

        if cached is not None:

            return {
                **cached,
                "cached": True,
                "cache_ttl": 1200
            }

    result = _fetch_security_headers(domain)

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