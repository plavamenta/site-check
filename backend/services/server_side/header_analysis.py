import re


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
