import http.client
import socket
import ssl
import ipaddress
import re

from datetime import datetime, timezone


# ==================== SECURITY HEADERS ====================

SECURITY_HEADERS = {
    "Content-Security-Policy": "Restricts permitted content sources.",
    "Strict-Transport-Security": "Enforces HTTPS connections.",
    "X-Frame-Options": "Restricts iframe embedding.",
    "X-Content-Type-Options": "Prevents MIME-type sniffing.",
    "Referrer-Policy": "Controls referrer information.",
    "Permissions-Policy": "Controls access to browser features."
}


# ==================== PUBLIC IP RESOLUTION ====================

def resolve_public_addresses(domain):

    records = socket.getaddrinfo(
        domain,
        443,
        type=socket.SOCK_STREAM
    )

    addresses = []

    for record in records:

        ip = ipaddress.ip_address(record[4][0])

        if (
            not ip.is_global
            or ip.is_multicast
            or ip.is_reserved
        ):
            raise ValueError(
                "Non-public destination detected"
            )

        if str(ip) not in addresses:
            addresses.append(str(ip))

    if not addresses:
        raise ValueError("No public IP addresses found")

    return addresses


# ==================== PINNED HTTPS CONNECTION ====================

class PublicHTTPSConnection(http.client.HTTPSConnection):

    def __init__(self, domain, address):

        super().__init__(
            domain,
            port=443,
            timeout=5,
            context=ssl.create_default_context()
        )

        self.address = address

    def connect(self):

        connection = socket.create_connection(
            (self.address, 443),
            timeout=self.timeout
        )

        try:

            self.sock = self._context.wrap_socket(
                connection,
                server_hostname=self.host
            )

        except Exception:

            connection.close()
            raise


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

def get_security_headers(domain):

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

                security_headers = analyze_headers(
                    headers
                )

                summary = summarize_headers(
                    security_headers
                )

                return {
                    **result,
                    "status": "ok",
                    "http_status": response.status,
                    "connected_ip": address,
                    "is_redirect": response.status in (
                        301, 302, 303, 307, 308
                    ),
                    "security_headers": security_headers,
                    "summary": summary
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