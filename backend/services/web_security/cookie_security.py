import re

from datetime import datetime, timezone
from email.utils import parsedate_to_datetime


# ==================== COOKIE PARSING ====================

def parse_cookie(header, hostname, request_path="/"):

    parts = header.split(";")

    if not parts or "=" not in parts[0]:
        return None

    name, _ = parts[0].split("=", 1)

    name = name.strip()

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
        "status": status
    }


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