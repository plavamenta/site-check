"""Passive observations from an already collected HTTP response."""

import re

BANNER_HEADERS = {
    "server": ("Server", "Server"),
    "x-powered-by": ("X-Powered-By", "Application"),
    "x-aspnet-version": ("X-AspNet-Version", "ASP.NET"),
    "x-aspnetmvc-version": ("X-AspNetMvc-Version", "ASP.NET MVC"),
    "x-generator": ("X-Generator", "Application"),
}

# Match explicit product names rather than inferring software from an IP or a port.
PRODUCT = re.compile(
    r"(?<![\w.-])(Microsoft-IIS|ASP\.NET MVC|ASP\.NET|Next\.js|"
    r"WordPress|Drupal|nginx|Apache|OpenResty|Cloudflare|Caddy|"
    r"Kestrel|LiteSpeed|PHP|Express|Gunicorn|Uvicorn|Tomcat)"
    r"(?:[/ ]([0-9]+(?:\.[0-9A-Za-z-]+){0,5}))?(?![\w.-])",
    re.IGNORECASE,
)
VERSION = re.compile(r"^[0-9]+(?:\.[0-9A-Za-z-]+){1,5}$")
PRODUCT_VERSION = re.compile(
    r"(?<![\w.-])[a-zA-Z][a-zA-Z0-9._-]*/[0-9]+(?:\.[0-9A-Za-z-]+){1,5}(?![\w.-])"
)


def values_for(headers, name):
    # This is the existing http_client contract: lowercase names, list values.
    values = headers.get(name, [])
    return (
        [v.strip() for v in values if isinstance(v, str)]
        if isinstance(values, list)
        else []
    )


def banner_observations(headers):
    observations = []
    technologies = {}
    for key, (name, category) in BANNER_HEADERS.items():
        for value in values_for(headers, key)[:10]:
            if not value:
                continue
            # Return a bounded, control-character-free display value.
            visible = "".join(c for c in value if ord(c) >= 32 and ord(c) != 127)[:512]
            matches = [(m[1], m[2]) for m in PRODUCT.finditer(visible)]
            if key in {"x-aspnet-version", "x-aspnetmvc-version"} and VERSION.fullmatch(
                visible
            ):
                matches.append((category, visible))
            observations.append(
                {
                    "header": name,
                    "value": visible,
                    "version_disclosed": bool(
                        PRODUCT_VERSION.search(visible)
                        or any(version for _, version in matches)
                    ),
                }
            )
            for product, version in matches:
                identity = (product.lower(), version, name)
                technologies[identity] = {
                    "product": product,
                    "version": version,
                    "header": name,
                    "evidence": "Response header",
                }
    return {"headers": observations, "technologies": list(technologies.values())}


# Split commas outside quoted authority values; treat clear and invalid syntax separately.
ALT_ENTRY = re.compile(
    r"^\s*(?P<protocol>[A-Za-z0-9!#$%&\x27*+.^_`|~-]+)\s*=\s*"
    r'"(?P<authority>(?:[^"\\]|\\.)+)"\s*'
    r"(?P<params>(?:;\s*[^;,]+)*)\s*$"
)
ALT_PARAM = re.compile(r"\s*([A-Za-z0-9_-]+)\s*=\s*([0-9]+)\s*")


def split_alt(value):
    entries, start, quoted, escape = [], 0, False, False
    for i, char in enumerate(value):
        if escape:
            escape = False
        elif quoted and char == "\\":
            escape = True
        elif char == '"':
            quoted = not quoted
        elif char == "," and not quoted:
            entries.append(value[start:i])
            start = i + 1
    if quoted or escape:
        return None
    return entries + [value[start:]]


def alt_svc_observations(headers):
    raw = values_for(headers, "alt-svc")
    result = {
        "status": "not_advertised",
        "http2": "not_advertised",
        "http3": "not_advertised",
        "draft_http3": [],
        "protocols": [],
        "raw": [item[:512] for item in raw[:10]],
    }
    if not raw:
        return result
    if len(raw) == 1 and raw[0].lower() == "clear":
        result["status"] = "cleared"
        return result
    if len(raw) > 10 or any(len(item) > 4096 for item in raw):
        result.update(status="invalid", http2="unknown", http3="unknown")
        return result

    protocols = []
    invalid = False
    ages = values_for(headers, "age")
    age = 0
    if ages:
        if len(ages) != 1 or not re.fullmatch(r"[0-9]{1,12}", ages[0]):
            invalid = True
        else:
            age = int(ages[0])

    for value in raw:
        parts = split_alt(value)
        if parts is None:
            invalid = True
            continue
        for part in parts:
            match = ALT_ENTRY.fullmatch(part)
            if not match:
                invalid = True
                continue
            # RFC alternative authority contains a port; never connect to it.
            authority = match["authority"]
            port = re.search(r":([0-9]{1,5})$", authority)
            if not port or not 1 <= int(port[1]) <= 65535:
                invalid = True
                continue
            lifetime = 86400
            seen = set()
            valid = True
            for param in match["params"].split(";")[1:]:
                name, _, value = param.strip().partition("=")
                name = name.strip().lower()
                if name in seen:
                    valid = False
                    break
                seen.add(name)
                if name == "ma":
                    parsed = ALT_PARAM.fullmatch(param)
                    if not parsed or len(parsed[2]) > 12:
                        valid = False
                        break
                    lifetime = int(parsed[2])
                elif not name or not value:
                    valid = False
                    break
            if not valid:
                invalid = True
                continue
            if lifetime > age:
                protocols.append(match["protocol"])

    result["protocols"] = sorted(set(protocols))
    result["draft_http3"] = sorted(
        {p for p in protocols if re.fullmatch(r"h3-[0-9]+", p)}
    )
    for key, protocol in (("http2", "h2"), ("http3", "h3")):
        result[key] = (
            "unknown"
            if invalid
            else ("advertised" if protocol in protocols else "not_advertised")
        )
    result["status"] = "invalid" if invalid else "observed"
    return result


def hsts_observations(headers, https):
    raw = values_for(headers, "strict-transport-security")
    report = {
        "status": "not_observed" if https else "not_applicable",
        "max_age": None,
        "include_subdomains": False,
        "preload_directive": False,
        "header_requirements_met": None,
        "raw": [v[:512] for v in raw[:10]],
    }
    if not https or not raw:
        return report
    if len(raw) != 1 or len(raw[0]) > 4096:
        report["status"] = "invalid"
        return report
    directives = {}
    for token in raw[0].split(";"):
        if not token.strip():
            continue
        name, equals, value = token.strip().partition("=")
        name = name.strip().lower()
        if not re.fullmatch(r"[a-z0-9-]+", name) or name in directives:
            report["status"] = "invalid"
            return report
        directives[name] = value.strip() if equals else None

    age = directives.get("max-age")
    if not isinstance(age, str) or not re.fullmatch(r'[0-9]{1,12}|"[0-9]{1,12}"', age):
        report["status"] = "invalid"
        return report
    for flag in ("includesubdomains", "preload"):
        if flag in directives and directives[flag] is not None:
            report["status"] = "invalid"
            return report
    report.update(
        status="disabled" if int(age.strip('"')) == 0 else "observed",
        max_age=int(age.strip('"')),
        include_subdomains="includesubdomains" in directives,
        preload_directive="preload" in directives,
    )
    report["header_requirements_met"] = (
        report["max_age"] >= 31536000
        and report["include_subdomains"]
        and report["preload_directive"]
    )
    return report


def analyze_response_insights(response):
    if response is None:
        return None
    headers = response["headers"]
    return {
        "information_disclosure": banner_observations(headers),
        "http_protocols": alt_svc_observations(headers),
        "hsts": hsts_observations(headers, response.get("protocol") == "HTTPS"),
    }
