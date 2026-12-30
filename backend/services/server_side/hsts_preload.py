"""Read-only Chromium preload-list status, not a submission or active probe."""

import http.client
import json
from datetime import datetime, timezone
from urllib.parse import urlencode

from services.common.deadline import HTTP_HOP_SECONDS, within_deadline
from services.common.domains import DOMAIN_PATTERN
from services.common.http_client import (
    PublicHTTPSConnection,
    resolve_public_addresses,
    response_budget,
)
from services.common.ttl_cache import TTLCache

HOST = "hstspreload.org"
LIMIT = 16 * 1024
VALID_STATUSES = {"preloaded", "pending", "unknown", "removed", "pending-removal"}
CACHE = TTLCache(
    ttl=3600,
    max_entries=256,
    cacheable=lambda result: result["status"] != "unavailable",
)


@within_deadline(HTTP_HOP_SECONDS)
def _lookup(domain):
    base = {
        "domain": domain,
        "source": "hstspreload.org",
        "checked_at": datetime.now(timezone.utc).isoformat(),
        "status": "unavailable",
        "preloaded_domain": None,
        "error": None,
    }
    connection = None
    try:
        # The destination is fixed. Only the encoded domain query is user-dependent.
        address = resolve_public_addresses(HOST, 443)[0]
        connection = PublicHTTPSConnection(HOST, address, 443)
        connection.timeout = 4
        connection.connect()
        with response_budget(connection):
            connection.request(
                "GET",
                "/api/v2/status?" + urlencode({"domain": domain}),
                headers={
                    "Accept": "application/json",
                    "User-Agent": "SiteCheck/1.0",
                    "Connection": "close",
                },
            )
            response = connection.getresponse()
            if response.status != 200:
                raise ValueError("Non-success provider response")
            body = response.read(LIMIT + 1)
            if len(body) > LIMIT:
                raise ValueError("Response exceeds limit")
        data = json.loads(body)
        if not isinstance(data, dict) or data.get("name") != domain:
            raise ValueError("Mismatched provider response")
        status = data.get("status")
        parent = data.get("preloadedDomain")
        if not isinstance(status, str) or status not in VALID_STATUSES:
            raise ValueError("Unexpected provider status")
        if parent:
            if not isinstance(parent, str) or not (
                domain == parent or domain.endswith("." + parent)
            ):
                raise ValueError("Unexpected preload domain")
        if status == "preloaded" and not parent:
            raise ValueError("Missing preload domain")
        return {**base, "status": status, "preloaded_domain": parent or None}
    except (OSError, ValueError, TypeError, IndexError, http.client.HTTPException):
        return {
            **base,
            "error": "Preload status service unavailable or returned an invalid response.",
        }
    finally:
        if connection is not None:
            connection.close()


def get_hsts_preload(domain, refresh=False):
    domain = domain.lower().strip().rstrip(".")
    if len(domain) > 253 or not DOMAIN_PATTERN.fullmatch(domain):
        raise ValueError("Invalid domain")
    return CACHE.get_or_fetch(domain, lambda: _lookup(domain), refresh=refresh)
