import re

from datetime import datetime, timezone
from email.utils import parsedate_to_datetime


# ==================== COOKIE PARSING ====================

def parse_cookie(header, hostname, request_path="/"):

    parts = header.split(";")

    if not parts or "=" not in parts[0]:
        return None

    name, cookie_value = parts[0].split("=", 1)

    name = name.strip()
    cookie_value = cookie_value.strip()

    if (
        len(cookie_value) >= 2
        and cookie_value.startswith('"')
        and cookie_value.endswith('"')
    ):
        cookie_value = cookie_value[1:-1]

    if not re.fullmatch(
        r"[!#$%&'*+\-.^_`|~0-9a-zA-Z]+",
        name
    ):
        return None

    attributes = {}

    for part in parts[1:]:

        key, separator, value = part.strip().partition("=")

        if key:
            attributes[key.lower()] = (
                value.strip() if separator else True
            )

    secure = "secure" in attributes
    http_only = "httponly" in attributes

    same_site = str(
        attributes.get("samesite", "")
    ).lower()

    if same_site in ("strict", "lax", "none"):
        same_site = same_site.capitalize()

    elif not same_site:
        same_site = "Not set"

    else:
        same_site = "Invalid"

    domain = attributes.get("domain")
    path = attributes.get("path")

    default_path = request_path.rsplit("/", 1)[0] or "/"

    effective_path = (
        path
        if isinstance(path, str) and path.startswith("/")
        else default_path
    )

    expires = attributes.get("expires")
    max_age = attributes.get("max-age")

    parsed_expires = None
    parsed_max_age = None

    if isinstance(expires, str):

        try:

            date = parsedate_to_datetime(expires)

            if date.tzinfo is None:
                date = date.replace(tzinfo=timezone.utc)

            parsed_expires = date.astimezone(
                timezone.utc
            ).isoformat()

        except (ValueError, TypeError, OverflowError):
            pass

    if isinstance(max_age, str):

        try:
            parsed_max_age = int(max_age)

        except ValueError:
            pass

    cookie_type = (
        "Persistent"
        if parsed_expires is not None
        or parsed_max_age is not None
        else "Session"
    )

    expired = False

    if parsed_max_age is not None:

        expired = parsed_max_age <= 0

    elif parsed_expires is not None:

        expired = (
            datetime.fromisoformat(parsed_expires)
            <= datetime.now(timezone.utc)
        )

    return {
        "name": name,
        "purpose": identify_cookie_purpose(name),
        "value_analysis": analyze_cookie_value(cookie_value),
        "secure": secure,
        "http_only": http_only,
        "same_site": same_site,

        "domain": (
            domain
            if isinstance(domain, str) and domain
            else hostname
        ),

        "host_only": "domain" not in attributes,

        "path": effective_path,
        "path_explicit_root": path == "/",

        "expires": parsed_expires,
        "max_age": parsed_max_age,
        "type": cookie_type,
        "expired": expired
    }

# ==================== COOKIE VALUE ANALYSIS ====================

def analyze_cookie_value(value):

    value = value or ""

    if not value:

        value_format = "Empty"

    elif re.fullmatch(
        r"[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+",
        value
    ):

        value_format = "JWT-like"

    elif (
        len(value) >= 16
        and len(value) % 2 == 0
        and re.fullmatch(r"[0-9a-fA-F]+", value)
    ):

        value_format = "Hexadecimal-like"

    elif value.isascii() and value.isdigit():

        value_format = "Numeric"

    elif re.fullmatch(
        r"[0-9a-fA-F]{8}-"
        r"[0-9a-fA-F]{4}-"
        r"[0-9a-fA-F]{4}-"
        r"[0-9a-fA-F]{4}-"
        r"[0-9a-fA-F]{12}",
        value
    ):

        value_format = "UUID-like"

    elif (
        len(value) >= 16
        and re.fullmatch(
            r"[A-Za-z0-9+/_-]+={0,2}",
            value
        )
    ):

        value_format = "Token / Base64-like"

    elif value.startswith(("{", "[")):

        value_format = "JSON-like"

    elif re.search(r"%[0-9a-fA-F]{2}", value):

        value_format = "URL-encoded-like"

    else:

        value_format = "Other / Unclassified"

    return {
        "length": len(value),
        "format": value_format,
        "empty": not bool(value)
    }

# ==================== COOKIE PURPOSE DETECTION ====================

def identify_cookie_purpose(name):

    name = name.lower()

    if name.startswith("__host-"):
        name = name[7:]

    elif name.startswith("__secure-"):
        name = name[9:]

    if (
        "csrf" in name
        or "xsrf" in name
    ):

        return "CSRF protection"

    if (
        name.startswith(("cf_", "__cf", "cf-"))
        or name in ("ak_bmsc", "bm_sz", "_abck")
    ):

        return "Security / Bot protection"

    if (
        name in (
            "phpsessid",
            "jsessionid",
            "asp.net_sessionid",
            "connect.sid",
            "sessionid",
            "session_id",
            "sid"
        )
        or "session" in name
        or "sessid" in name
    ):

        return "Session management"

    if any(word in name for word in (
        "auth", "access_token",
        "refresh_token", "jwt", "login"
    )):

        return "Possible authentication"

    if any(word in name for word in (
        "consent", "cookie_policy",
        "gdpr", "cookie_notice"
    )):

        return "Consent management"

    if (
        name in ("_ga", "_gid", "_gat", "_fbp", "_gcl_au")
        or name.startswith(("_ga_", "_gat_"))
        or any(word in name for word in (
            "analytics", "tracking", "visitor"
        ))
    ):

        return "Analytics / Tracking"

    if any(word in name for word in (
        "cart", "basket", "checkout"
    )):

        return "E-commerce"

    if any(word in name for word in (
        "language", "locale", "theme",
        "preference", "currency"
    )):

        return "User preferences"

    if any(word in name for word in (
        "affinity", "route", "loadbalancer",
        "awsalb"
    )):

        return "Load balancing"

    return "Unknown"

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
