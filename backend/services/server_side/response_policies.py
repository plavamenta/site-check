"""Passive observations of cache and cross-origin headers."""

import re

from services.server_side.response_insights import values_for

TOKEN = r"[!#$%&'*+.^_`|~0-9A-Za-z-]+"
QUOTED = r'"(?:[^"\\]|\\.)*"'
DIRECTIVE = re.compile(rf"^({TOKEN})(?:\s*=\s*({TOKEN}|{QUOTED}))?$")
DELTA = {"max-age", "s-maxage", "stale-while-revalidate", "stale-if-error"}
FLAGS = {
    "no-store",
    "public",
    "must-revalidate",
    "proxy-revalidate",
    "immutable",
    "no-transform",
    "must-understand",
}


def split_directives(value):
    parts, start, quoted, escaped = [], 0, False, False
    for i, char in enumerate(value):
        if escaped:
            escaped = False
        elif quoted and char == "\\":
            escaped = True
        elif char == '"':
            quoted = not quoted
        elif char == "," and not quoted:
            parts.append(value[start:i].strip())
            start = i + 1
    return parts + [value[start:].strip()], quoted or escaped


def display(values):
    return [re.sub(r"[\x00-\x1f\x7f]", " ", v)[:1000] for v in values[:10]]


def analyze_cache(headers):
    values = values_for(headers, "cache-control")
    directives, notes, issues = {}, [], []
    for value in values:
        parts, malformed = split_directives(value)
        if malformed:
            issues.append("Unterminated quoted directive.")
        for part in parts:
            if not part:
                continue
            match = DIRECTIVE.fullmatch(part)
            if not match:
                issues.append("Malformed cache directive.")
                continue
            name, raw = match.groups()
            name = name.lower()
            argument = raw.strip('"') if raw is not None else None
            if name in directives:
                issues.append(f"Repeated {name}; cache interpretation may vary.")
                continue
            if name in DELTA:
                if argument is None or not re.fullmatch(r"[0-9]{1,12}", argument):
                    issues.append(f"Invalid or unsupported numeric value for {name}.")
                    continue
                argument = int(argument)
            elif name in FLAGS and argument is not None:
                issues.append(f"{name} should not have a value.")
                continue
            elif name in {"private", "no-cache"} and raw is not None:
                if not raw.startswith('"') or not all(
                    re.fullmatch(TOKEN, field.strip()) for field in argument.split(",")
                ):
                    issues.append(f"Review the field-name list for {name}.")
                    continue
            directives[name] = argument

    if not values:
        notes.append(
            "Cache-Control absent. Heuristic caching or other headers may still apply."
        )
    elif not directives:
        issues.append("No recognizable cache directive.")
    if "no-store" in directives:
        notes.append("no-store directs caches not to store this response.")
        if "public" in directives or "s-maxage" in directives:
            issues.append(
                "no-store appears alongside explicit shared-cache directives; review intent."
            )
    else:
        if "private" in directives:
            notes.append(
                "private disallows shared-cache storage; private caches may store the response."
                if directives["private"] is None
                else "Qualified private restricts shared-cache storage of named fields, not necessarily the entire response."
            )
            if "public" in directives or "s-maxage" in directives:
                issues.append(
                    "private appears alongside shared-cache directives; review intent."
                )
        if "no-cache" in directives:
            notes.append(
                "no-cache requires revalidation before reuse (qualified forms can apply to named fields); it is not no-store."
            )
        if "max-age" in directives:
            notes.append(
                f"Advertised freshness lifetime: {directives['max-age']} seconds."
            )
        if "s-maxage" in directives:
            notes.append(
                f"Shared-cache freshness: {directives['s-maxage']} seconds; overrides max-age for shared caches."
            )
        if "public" in directives or "s-maxage" in directives:
            notes.append(
                "Explicit shared-cache directives observed; public resources may intentionally use them."
            )
            if values_for(headers, "set-cookie"):
                issues.append(
                    "Shared-cache directives and Set-Cookie coexist; review personalization. No sensitive caching is established."
                )
        if "must-revalidate" in directives:
            notes.append("Once stale, the response must be revalidated before reuse.")
        if "immutable" in directives:
            notes.append(
                "immutable signals the representation will not change while fresh."
            )
    return {
        "status": "review" if issues else "observed" if values else "not_observed",
        "values": display(values),
        "directives": [
            {"name": k, "value": v} for k, v in list(directives.items())[:50]
        ],
        "notes": notes,
        "issues": list(dict.fromkeys(issues)),
        "set_cookie_observed": bool(values_for(headers, "set-cookie")),
        "vary": display(values_for(headers, "vary")),
        "age": display(values_for(headers, "age")),
        "expires": display(values_for(headers, "expires")),
    }


CROSS_ORIGIN = {
    "Cross-Origin-Opener-Policy": {
        "unsafe-none": "Default opener behavior; no additional opener isolation.",
        "same-origin": "Separates cross-origin documents into different browsing context groups.",
        "same-origin-allow-popups": "Allows selected popup compatibility; not equivalent to same-origin isolation.",
        "noopener-allow-popups": "Separates opener relationships with popup compatibility; browser support varies.",
    },
    "Cross-Origin-Resource-Policy": {
        "same-origin": "Restricts no-cors resource loads to the same origin.",
        "same-site": "Restricts no-cors resource loads to the same site.",
        "cross-origin": "Allows cross-origin no-cors embedding of this resource.",
    },
    "Cross-Origin-Embedder-Policy": {
        "unsafe-none": "Default behavior; no extra embedding restrictions.",
        "require-corp": "Cross-origin resources require suitable CORP or CORS permission.",
        "credentialless": "Cross-origin no-cors requests omit credentials; CORS-mode requests still use CORS.",
    },
}
POLICY = re.compile(r'([a-z-]+)(?:\s*;\s*report-to\s*=\s*"(?:[^"\\]|\\.)*")?')


def cross_origin_row(headers, name, choices, report_only=False):
    field = name + ("-Report-Only" if report_only else "")
    values = values_for(headers, field.lower())
    result = {
        "header": field,
        "mode": "report_only" if report_only else "enforce",
        "values": display(values),
        "policy": None,
    }
    if not values:
        return {
            **result,
            "status": "not_observed",
            "detail": "Not observed; absence is context-dependent.",
        }
    match = POLICY.fullmatch(values[0]) if len(values) == 1 else None
    if (
        not match
        or match[1] not in choices
        or (name == "Cross-Origin-Resource-Policy" and values[0] != match[1])
    ):
        return {
            **result,
            "status": "review",
            "detail": "Multiple, unknown or unsupported policy values; enforcement not established.",
        }
    detail = choices[match[1]]
    if report_only:
        detail += " Reporting only; does not enforce this policy."
    return {**result, "status": "observed", "policy": match[1], "detail": detail}


def analyze_response_policies(headers, *, https):
    rows = [
        cross_origin_row(headers, name, choices)
        for name, choices in CROSS_ORIGIN.items()
    ]
    rows += [
        cross_origin_row(headers, name, choices, report_only=True)
        for name, choices in CROSS_ORIGIN.items()
        if name != "Cross-Origin-Resource-Policy"
        and values_for(headers, (name + "-Report-Only").lower())
    ]
    enforced = {r["header"]: r["policy"] for r in rows if r["mode"] == "enforce"}
    return {
        "cache_control": analyze_cache(headers),
        "cross_origin": rows,
        "isolation_candidate": (
            https
            and enforced["Cross-Origin-Opener-Policy"] == "same-origin"
            and enforced["Cross-Origin-Embedder-Policy"]
            in {"require-corp", "credentialless"}
        ),
    }
