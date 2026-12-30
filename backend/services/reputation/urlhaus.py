import os
from datetime import datetime, timezone

import requests

from schemas.api import APIStatus as S
from services.common import provider_http
from services.common.outcomes import (
    array_value,
    http_failure,
    json_object,
    mark_failure,
    object_value,
    optional_text,
)
from services.reputation.cache import create_reputation_cache

_cache = create_reputation_cache()


def _fetch(domain):
    result = {
        "source": "URLhaus",
        "target": domain,
        "checked_at": datetime.now(timezone.utc).isoformat(),
    }
    token = os.getenv("URLHAUS_API_KEY")
    if not token:
        return mark_failure(
            {**result, "status": "error"},
            S.UNAVAILABLE,
            "NOT_CONFIGURED",
            "URLhaus API key not configured",
        )

    try:
        response = provider_http.post(
            "https://urlhaus-api.abuse.ch/v1/host/",
            headers={"Auth-Key": token, "Accept": "application/json"},
            data={"host": domain},
            timeout=15,
            allow_redirects=False,
        )
        if response.status_code == 429:
            return mark_failure(
                {**result, "status": "rate_limited"},
                S.RATE_LIMITED,
                "PROVIDER_RATE_LIMIT",
                "URLhaus quota reached",
            )
        if response.status_code in (401, 403):
            return mark_failure(
                {**result, "status": "error"},
                S.BLOCKED,
                "PROVIDER_ACCESS_DENIED",
                "URLhaus API access denied",
            )
        if response.status_code != 200:
            return mark_failure(
                {**result, "status": "error"},
                http_failure(response.status_code),
                "PROVIDER_HTTP_ERROR",
                f"URLhaus returned HTTP {response.status_code}",
            )

        data = json_object(response)
        query_status = data.get("query_status")
        if query_status == "no_results":
            return {**result, "status": "no_data", "url_count": 0, "urls": []}
        if query_status != "ok":
            return mark_failure(
                {**result, "status": "error"},
                S.UNAVAILABLE,
                "PROVIDER_REJECTED",
                "URLhaus could not complete the lookup",
            )

        urls = []
        for item in array_value(
            data.get("urls", []) if data.get("urls") is not None else []
        )[:100]:
            object_value(item)
            # Render indicators as inert, defanged text.
            url = (
                (optional_text(item.get("url")) or "")
                .replace("http://", "hxxp://")
                .replace("https://", "hxxps://")
                .replace(".", "[.]")
            )
            urls.append(
                {
                    "id": item.get("id"),
                    "url": url,
                    "status": item.get("url_status"),
                    "date_added": item.get("date_added"),
                    "threat": item.get("threat"),
                    "tags": item.get("tags") or [],
                }
            )
        count = int(data["url_count"]) if data.get("url_count") is not None else None
        return {
            **result,
            "status": "ok",
            "first_seen": data.get("firstseen"),
            "url_count": count,
            "returned_count": len(urls),
            "online_count": sum(u["status"] == "online" for u in urls),
            "offline_count": sum(u["status"] == "offline" for u in urls),
            "unknown_count": sum(
                u["status"] not in ("online", "offline") for u in urls
            ),
            "blacklists": data.get("blacklists") or {},
            "urls": urls,
        }
    except requests.RequestException:
        return mark_failure(
            {**result, "status": "error"},
            S.UNAVAILABLE,
            "PROVIDER_CONNECTION",
            "URLhaus lookup failed",
        )
    except (ValueError, TypeError, AttributeError, KeyError):
        return mark_failure(
            {**result, "status": "error"},
            S.ERROR,
            "INVALID_PROVIDER_RESPONSE",
            "URLhaus returned an invalid response",
        )


def get_urlhaus_reputation(domain: str, refresh: bool = False):
    domain = domain.lower().strip().rstrip(".")
    return _cache.get_or_fetch(domain, lambda: _fetch(domain), refresh=refresh)
