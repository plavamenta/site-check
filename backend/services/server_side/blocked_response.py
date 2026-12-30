"""Bounded display-only evidence from an actual HTTP 403 response."""

import re

MAX_FIELDS = 100
MAX_VALUE_LENGTH = 1024

# Return all observed field names, but only display values of known public
# response metadata. Cookies, credentials, redirects and unknown extension
# fields may contain session identifiers or other sensitive data.
VISIBLE_FIELDS = {
    "date",
    "server",
    "content-type",
    "content-length",
    "content-encoding",
    "content-language",
    "transfer-encoding",
    "connection",
    "age",
    "expires",
    "cache-control",
    "pragma",
    "vary",
    "last-modified",
    "allow",
    "retry-after",
    "strict-transport-security",
    "x-frame-options",
    "x-content-type-options",
    "referrer-policy",
    "permissions-policy",
    "content-security-policy",
    "content-security-policy-report-only",
    "cross-origin-opener-policy",
    "cross-origin-opener-policy-report-only",
    "cross-origin-resource-policy",
    "cross-origin-embedder-policy",
    "cross-origin-embedder-policy-report-only",
    "access-control-allow-origin",
    "access-control-allow-credentials",
    "access-control-allow-methods",
    "access-control-allow-headers",
    "access-control-expose-headers",
    "access-control-max-age",
    "cf-mitigated",
    "cf-cache-status",
    "cf-ray",
    "x-cache",
    "x-cache-hits",
    "via",
    "alt-svc",
    "x-powered-by",
}
CSP_NONCE = re.compile(r"'nonce-[^'\s]*'", re.IGNORECASE)
CONTROL_CHAR = re.compile(r"[\x00-\x1f\x7f]")


def describe_blocked_response(response, url):
    """Do not score these headers or imply that the original page was retrieved."""
    if response is None or response["http_status"] != 403:
        return None

    fields = []
    total_fields = 0
    for name, values in response["headers"].items():
        for raw in values:
            total_fields += 1
            if len(fields) >= MAX_FIELDS:
                continue
            name_display = CONTROL_CHAR.sub(" ", name)[:128]
            if name.lower() not in VISIBLE_FIELDS:
                fields.append(
                    {
                        "name": name_display,
                        "value": None,
                        "redacted": True,
                        "truncated": False,
                    }
                )
                continue

            value = CONTROL_CHAR.sub(" ", raw)
            if name.lower() in (
                "content-security-policy",
                "content-security-policy-report-only",
            ):
                value = CSP_NONCE.sub("'nonce-[redacted]'", value)

            fields.append(
                {
                    "name": name_display,
                    "value": value[:MAX_VALUE_LENGTH],
                    "redacted": value != CONTROL_CHAR.sub(" ", raw),
                    "truncated": len(value) > MAX_VALUE_LENGTH,
                }
            )

    return {
        "http_status": 403,
        "url": url,
        "total_fields": total_fields,
        "fields": fields,
        "truncated": total_fields > MAX_FIELDS,
    }
