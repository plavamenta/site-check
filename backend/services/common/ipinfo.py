"""Shared, bounded IPinfo Lite observations for both hosting reports."""

import ipaddress
import os
from datetime import datetime, timezone
from hashlib import sha256
from threading import BoundedSemaphore

import requests
from schemas.api import APIStatus as S

from services.common import provider_http
from services.common.network import is_public_ip
from services.common.outcomes import (
    http_failure,
    json_object,
    mark_failure,
    optional_text,
)
from services.common.ttl_cache import TTLCache

IPINFO_URL = "https://api.ipinfo.io/lite"
CACHE_TTL = 900
CACHE = TTLCache(
    ttl=CACHE_TTL,
    max_entries=512,
    cacheable=lambda report: report["error"] is None,
)
WORKERS = BoundedSemaphore(4)


def new_report(address):
    return {
        "ip": address,
        "provider": None,
        "asn": None,
        "network_domain": None,
        "country": None,
        "country_code": None,
        "continent": None,
        "checked_at": datetime.now(timezone.utc).isoformat(),
        "error": None,
    }


def fetch_ip_details(address, token):
    report = new_report(address)
    if not WORKERS.acquire(blocking=False):
        return mark_failure(
            report, S.UNAVAILABLE, "BUSY", "IPinfo lookups are busy. Try again later."
        )

    try:
        response = provider_http.get(
            f"{IPINFO_URL}/{address}",
            headers={"Authorization": f"Bearer {token}"},
            timeout=8,
            allow_redirects=False,
        )
        status = response.status_code
        if status == 401:
            return mark_failure(
                report, S.BLOCKED, "PROVIDER_ACCESS_DENIED", "Invalid IPinfo token"
            )
        if status == 429:
            return mark_failure(
                report,
                S.RATE_LIMITED,
                "PROVIDER_RATE_LIMIT",
                "IPinfo rate limit exceeded",
            )
        if status != 200:
            return mark_failure(
                report,
                http_failure(status),
                "PROVIDER_HTTP_ERROR",
                f"IPinfo returned HTTP {status}",
            )

        data = json_object(response)
        if "ip" in data and (
            not isinstance(data["ip"], str)
            or str(ipaddress.ip_address(data["ip"])) != address
        ):
            raise ValueError("Mismatched IPinfo address")
        report.update(
            {
                "provider": optional_text(data.get("as_name")),
                "asn": optional_text(data.get("asn")),
                "network_domain": optional_text(data.get("as_domain")),
                "country": optional_text(data.get("country")),
                "country_code": optional_text(data.get("country_code")),
                "continent": optional_text(data.get("continent")),
            }
        )
        return report
    except requests.RequestException:
        return mark_failure(
            report, S.UNAVAILABLE, "PROVIDER_CONNECTION", "IPinfo connection failed"
        )
    except (ValueError, TypeError, AttributeError):
        return mark_failure(
            report, S.ERROR, "INVALID_PROVIDER_RESPONSE", "Invalid IPinfo response"
        )
    finally:
        WORKERS.release()


def get_ip_details(address):
    """One cache entry per canonical public IP and configured credential."""
    if not is_public_ip(address):
        return mark_failure(
            {**new_report(address), "cached": False},
            S.BLOCKED,
            "DESTINATION_BLOCKED",
            "Non-public IP address",
        )
    address = str(ipaddress.ip_address(address))
    token = os.getenv("IPINFO_TOKEN")
    if not token:
        return mark_failure(
            {**new_report(address), "cached": False},
            S.UNAVAILABLE,
            "NOT_CONFIGURED",
            "IPinfo token not configured",
        )

    key = (address, sha256(token.encode()).digest())
    return CACHE.get_or_fetch(key, lambda: fetch_ip_details(address, token))
