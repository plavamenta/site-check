import ipaddress
import os
from datetime import datetime, timezone

import requests

from schemas.api import APIStatus as S
from services.common import provider_http
from services.common.outcomes import (
    ProviderPayloadError,
    array_value,
    http_failure,
    json_object,
    mark_failure,
    object_value,
    optional_boolean,
    optional_integer,
    optional_text,
)
from services.reputation.cache import create_reputation_cache

_cache = create_reputation_cache(cacheable_statuses=("ok",))


def _fetch(ip):
    result = {
        "source": "AbuseIPDB",
        "ip": ip,
        "checked_at": datetime.now(timezone.utc).isoformat(),
    }
    token = os.getenv("ABUSEIPDB_API_KEY")
    if not token:
        return mark_failure(
            {**result, "status": "error"},
            S.UNAVAILABLE,
            "NOT_CONFIGURED",
            "AbuseIPDB API key not configured",
        )
    try:
        response = provider_http.get(
            "https://api.abuseipdb.com/api/v2/check",
            headers={"Key": token, "Accept": "application/json"},
            params={"ipAddress": ip, "maxAgeInDays": 90, "verbose": ""},
            timeout=15,
            allow_redirects=False,
        )
        if response.status_code == 429:
            return mark_failure(
                {**result, "status": "rate_limited"},
                S.RATE_LIMITED,
                "PROVIDER_RATE_LIMIT",
                "AbuseIPDB API quota reached",
            )
        if response.status_code in (401, 403):
            return mark_failure(
                {**result, "status": "error"},
                S.BLOCKED,
                "PROVIDER_ACCESS_DENIED",
                "AbuseIPDB API access denied",
            )
        if response.status_code != 200:
            return mark_failure(
                {**result, "status": "error"},
                http_failure(response.status_code),
                "PROVIDER_HTTP_ERROR",
                f"AbuseIPDB returned HTTP {response.status_code}",
            )
        data = object_value(json_object(response)["data"])
        if not isinstance(data, dict):
            raise ValueError()
        score = data.get("abuseConfidenceScore")
        if type(score) is not int or not 0 <= score <= 100:
            raise ProviderPayloadError("Invalid confidence score")
        reports = [
            {
                "reported_at": item.get("reportedAt"),
                "categories": item.get("categories") or [],
                "country": item.get("reporterCountryCode"),
            }
            for item in array_value(
                data.get("reports", []) if data.get("reports") is not None else []
            )
            if object_value(item)
        ]
        reports.sort(
            key=lambda item: optional_text(item["reported_at"]) or "", reverse=True
        )
        return {
            **result,
            "status": "ok",
            "abuse_confidence_score": score,
            "total_reports": optional_integer(data.get("totalReports")),
            "distinct_reporters": optional_integer(data.get("numDistinctUsers")),
            "last_reported_at": data.get("lastReportedAt"),
            "isp": data.get("isp"),
            "country": data.get("countryName") or data.get("countryCode"),
            "usage_type": data.get("usageType"),
            "is_tor": optional_boolean(data.get("isTor")),
            "is_whitelisted": optional_boolean(data.get("isWhitelisted")),
            "reports": reports[:50],
            "reporting_days": 90,
        }
    except requests.RequestException:
        return mark_failure(
            {**result, "status": "error"},
            S.UNAVAILABLE,
            "PROVIDER_CONNECTION",
            "AbuseIPDB lookup failed",
        )
    except (ValueError, KeyError, TypeError):
        return mark_failure(
            {**result, "status": "error"},
            S.ERROR,
            "INVALID_PROVIDER_RESPONSE",
            "AbuseIPDB returned an invalid response",
        )


def get_abuseipdb_reputation(ip: str, refresh: bool = False):
    address = ipaddress.ip_address(ip)
    if not address.is_global or address.is_multicast:
        raise ValueError("Only public unicast addresses are supported")
    ip = str(address)
    return _cache.get_or_fetch(ip, lambda: _fetch(ip), refresh=refresh)
