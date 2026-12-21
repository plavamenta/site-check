from services.server_side.cookie_parser import parse_cookie


# ==================== COOKIE SECURITY ANALYSIS ====================

def analyze_cookie(cookie):

    findings = []

    if not cookie["secure"]:

        findings.append({
            "severity": "warning",
            "message": "Secure flag is missing"
        })

    if not cookie["http_only"]:

        findings.append({
            "severity": "review",
            "message": "Cookie is accessible to JavaScript"
        })

    if cookie["same_site"] == "Not set":

        findings.append({
            "severity": "review",
            "message": "SameSite policy is not explicitly set"
        })

    if cookie["same_site"] == "Invalid":

        findings.append({
            "severity": "warning",
            "message": "Invalid SameSite attribute"
        })

    if (
        cookie["same_site"] == "None"
        and not cookie["secure"]
    ):

        findings.append({
            "severity": "warning",
            "message": "SameSite=None requires Secure"
        })

    if not cookie["host_only"]:

        findings.append({
            "severity": "review",
            "message": "Cookie declares a Domain attribute"
        })

    if cookie["name"].startswith("__Secure-"):

        if not cookie["secure"]:

            findings.append({
                "severity": "warning",
                "message": "Invalid __Secure- cookie configuration"
            })

    if cookie["name"].startswith("__Host-"):

        if (
            not cookie["secure"]
            or not cookie["host_only"]
            or not cookie["path_explicit_root"]
        ):

            findings.append({
                "severity": "warning",
                "message": "Invalid __Host- cookie configuration"
            })

    if cookie["expired"]:

        status = "Expired / deleted"

    elif findings:

        status = "Review required"

    else:

        status = "Protected attributes"

    return {
        **cookie,
        "findings": findings,
        "status": status,
        "recommendations": get_cookie_recommendations(cookie)
    }

# ==================== COOKIE RECOMMENDATIONS ====================

def get_cookie_recommendations(cookie):

    recommendations = []

    if cookie.get("expired"):

        return recommendations

    if not cookie.get("secure"):

        recommendations.append({
            "severity": "warning",
            "message": (
                "Enable Secure to restrict cookie "
                "transmission to secure connections."
            )
        })

    if not cookie.get("http_only"):

        recommendations.append({
            "severity": "review",
            "message": (
                "Enable HttpOnly for sensitive cookies "
                "that do not require JavaScript access."
            )
        })

    same_site = str(
        cookie.get("same_site") or ""
    ).lower().strip()

    if same_site == "none":

        if not cookie.get("secure"):

            recommendations.append({
                "severity": "warning",
                "message": (
                    "SameSite=None requires "
                    "the Secure attribute."
                )
            })

        else:

            recommendations.append({
                "severity": "info",
                "message": (
                    "Confirm that cross-site cookie "
                    "usage is necessary."
                )
            })

    elif same_site not in ("strict", "lax"):

        recommendations.append({
            "severity": "review",
            "message": (
                "Configure an appropriate explicit "
                "SameSite policy."
            )
        })

    if cookie.get("host_only") is False:

        recommendations.append({
            "severity": "review",
            "message": (
                "Remove the Domain attribute if access "
                "from subdomains is not required."
            )
        })

    if cookie["name"].startswith("__Host-") and (
        not cookie["host_only"] or not cookie["path_explicit_root"]
    ):
        recommendations.append({
            "severity": "warning",
            "message": (
                "__Host- cookies require Secure, an explicit "
                "Path=/ and no Domain attribute."
            )
        })

    return recommendations

# ==================== COOKIE SUMMARY ====================

def get_cookie_security(
    headers,
    hostname,
    request_path="/"
):

    cookies = []
    skipped = 0

    for header in headers.get("set-cookie", []):

        cookie = parse_cookie(
            header,
            hostname,
            request_path
        )

        if cookie is None:

            skipped += 1
            continue

        cookies.append(
            analyze_cookie(cookie)
        )

    return {

        "cookies": cookies,
        "unparsed_count": skipped,

        "summary": {

            "total": len(cookies),

            "secure": sum(
                cookie["secure"]
                for cookie in cookies
            ),

            "http_only": sum(
                cookie["http_only"]
                for cookie in cookies
            ),

            "review": sum(
                cookie["status"] == "Review required"
                for cookie in cookies
            )

        }

    }
