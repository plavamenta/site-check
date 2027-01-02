import os
from datetime import datetime, timezone

import requests

from schemas.api import APIStatus as S
from services.common import provider_http
from services.common.outcomes import (
    http_failure,
    json_object,
    mark_failure,
    object_value,
    optional_boolean,
    optional_text,
)
from services.common.ttl_cache import TTLCache


def _fetch_ip_privacy(ip: str):

    token = os.getenv("PROXYCHECK_API_KEY")

    params = {}

    if token:
        params["key"] = token

    try:
        response = provider_http.get(
            f"https://proxycheck.io/v3/{ip}",
            params=params,
            timeout=15,
            allow_redirects=False,
        )

        if response.status_code == 429:
            return mark_failure(
                {"ip": ip},
                S.RATE_LIMITED,
                "PROVIDER_RATE_LIMIT",
                "ProxyCheck rate limit reached",
            )

        if response.status_code in (401, 403):
            return mark_failure(
                {"ip": ip},
                S.BLOCKED,
                "PROVIDER_ACCESS_DENIED",
                "ProxyCheck API access denied",
            )

        if response.status_code != 200:
            return mark_failure(
                {"ip": ip},
                http_failure(response.status_code),
                "PROVIDER_HTTP_ERROR",
                f"ProxyCheck returned HTTP {response.status_code}",
            )

        data = json_object(response)

        if data.get("status") not in ("ok", "warning"):
            return mark_failure(
                {"ip": ip},
                S.UNAVAILABLE,
                "PROVIDER_REJECTED",
                "ProxyCheck lookup failed",
            )

        info = data.get(ip)

        if not isinstance(info, dict):
            return mark_failure(
                {"ip": ip},
                S.ERROR,
                "INVALID_PROVIDER_RESPONSE",
                "No IP information returned",
            )

        detections = object_value(info.get("detections", {}))
        # ProxyCheck v3 returns null when no operator is identified.
        operator = info.get("operator")
        operator = {} if operator is None else object_value(operator)

        return {
            "ip": ip,
            "is_anonymous": optional_boolean(detections.get("anonymous")),
            "vpn": optional_boolean(detections.get("vpn")),
            "proxy": optional_boolean(detections.get("proxy")),
            "tor": optional_boolean(detections.get("tor")),
            "hosting": optional_boolean(detections.get("hosting")),
            "residential_proxy": optional_boolean(detections.get("residential_proxy")),
            "service": optional_text(operator.get("name")),
            "confidence": detections.get("confidence"),
            "first_seen": detections.get("first_seen"),
            "last_seen": detections.get("last_seen"),
            "risk": detections.get("risk"),
            "source": "ProxyCheck.io",
            "checked_at": datetime.now(timezone.utc).isoformat(),
            "error": None,
        }

    except requests.Timeout:
        return mark_failure(
            {"ip": ip},
            S.UNAVAILABLE,
            "PROVIDER_TIMEOUT",
            "ProxyCheck request timed out",
        )

    except requests.RequestException:
        return mark_failure(
            {"ip": ip}, S.UNAVAILABLE, "PROVIDER_CONNECTION", "IP privacy lookup failed"
        )

    except ValueError:
        return mark_failure(
            {"ip": ip},
            S.ERROR,
            "INVALID_PROVIDER_RESPONSE",
            "Invalid response from ProxyCheck",
        )


_ip_privacy_cache = TTLCache(
    ttl=300,
    max_entries=128,
    cacheable=lambda result: (
        result.get("error") is None
        and any(
            result.get(field) is not None
            for field in (
                "is_anonymous",
                "vpn",
                "proxy",
                "tor",
                "hosting",
                "residential_proxy",
                "confidence",
                "risk",
                "service",
                "first_seen",
                "last_seen",
            )
        )
    ),
)


def get_ip_privacy(ip: str):
    return _ip_privacy_cache.get_or_fetch(ip, lambda: _fetch_ip_privacy(ip))
