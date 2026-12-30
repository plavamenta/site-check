import base64
import os
from datetime import datetime, timezone
from urllib.parse import quote

import requests

from schemas.api import APIStatus as S
from services.common import provider_http
from services.common.outcomes import (
    ProviderPayloadError,
    http_failure,
    json_object,
    mark_failure,
    object_value,
    optional_text,
    text_array,
)
from services.reputation.cache import create_reputation_cache


def _fetch_virustotal_reputation(target: str, kind: str = "domain"):
    token = os.getenv("VIRUSTOTAL_API_KEY") or os.getenv("VT_API_KEY")
    result = {
        "source": "VirusTotal",
        "target": target,
        "kind": kind,
        "checked_at": datetime.now(timezone.utc).isoformat(),
    }

    if not token:
        return mark_failure(
            {**result, "status": "error"},
            S.UNAVAILABLE,
            "NOT_CONFIGURED",
            "VirusTotal API key not configured",
        )

    if kind == "url":
        identifier = (
            base64.urlsafe_b64encode(target.encode("utf-8")).decode("ascii").rstrip("=")
        )
        path = f"urls/{identifier}"
    elif kind in {"domain", "ip", "hash"}:
        collection = {"domain": "domains", "ip": "ip_addresses", "hash": "files"}[kind]
        path = f"{collection}/{quote(target, safe='')}"
    else:
        raise ValueError("Unsupported VirusTotal lookup kind")

    try:
        response = provider_http.get(
            f"https://www.virustotal.com/api/v3/{path}",
            headers={"x-apikey": token, "Accept": "application/json"},
            timeout=15,
            allow_redirects=False,
        )

        if response.status_code == 404:
            return {**result, "status": "no_data"}
        if response.status_code == 429:
            return mark_failure(
                {**result, "status": "rate_limited"},
                S.RATE_LIMITED,
                "PROVIDER_RATE_LIMIT",
                "VirusTotal API quota reached. Try again later.",
            )
        if response.status_code in (401, 403):
            return mark_failure(
                {**result, "status": "error"},
                S.BLOCKED,
                "PROVIDER_ACCESS_DENIED",
                "VirusTotal API access denied",
            )
        if response.status_code != 200:
            return mark_failure(
                {**result, "status": "error"},
                http_failure(response.status_code),
                "PROVIDER_HTTP_ERROR",
                f"VirusTotal returned HTTP {response.status_code}",
            )

        attrs = object_value(object_value(json_object(response)["data"])["attributes"])
        stats = attrs.get("last_analysis_stats")
        if stats is not None:
            object_value(stats)
            if any(type(value) is not int or value < 0 for value in stats.values()):
                raise ProviderPayloadError("Invalid engine counts")
        if not stats:
            return {**result, "status": "no_data"}

        engines = []
        for name, item in object_value(
            attrs.get("last_analysis_results")
            if attrs.get("last_analysis_results") is not None
            else {}
        ).items():
            object_value(item)
            for key in ("engine_name", "category", "result"):
                optional_text(item.get(key))
            engines.append(
                {
                    "engine": item.get("engine_name") or name,
                    "category": item.get("category"),
                    "result": item.get("result"),
                }
            )

        order = {"malicious": 0, "suspicious": 1, "harmless": 2, "undetected": 3}
        engines.sort(
            key=lambda item: (order.get(item["category"], 4), item["engine"].lower())
        )

        total = sum(v for v in stats.values() if type(v) is int and v >= 0)
        if total == 0:
            return {**result, "status": "no_data"}

        return {
            **result,
            "status": "ok",
            "stats": stats,
            "total_engines": total,
            "engines": engines,
            "reputation": attrs.get("reputation"),
            "votes": attrs.get("total_votes"),
            "categories": object_value(
                attrs.get("categories", {})
                if attrs.get("categories") is not None
                else {}
            ),
            "tags": text_array(
                attrs.get("tags", []) if attrs.get("tags") is not None else []
            ),
            "last_analysis_date": attrs.get("last_analysis_date"),
            "final_url": attrs.get("last_final_url") if kind == "url" else None,
        }

    except requests.Timeout:
        return mark_failure(
            {**result, "status": "error"},
            S.UNAVAILABLE,
            "PROVIDER_TIMEOUT",
            "VirusTotal lookup timed out",
        )
    except requests.RequestException:
        return mark_failure(
            {**result, "status": "error"},
            S.UNAVAILABLE,
            "PROVIDER_CONNECTION",
            "VirusTotal lookup failed",
        )
    except (ValueError, KeyError, TypeError, AttributeError):
        return mark_failure(
            {**result, "status": "error"},
            S.ERROR,
            "INVALID_PROVIDER_RESPONSE",
            "VirusTotal returned an invalid response",
        )


_cache = create_reputation_cache()


def get_virustotal_reputation(target: str, kind: str = "domain", refresh: bool = False):
    key = (kind, target)
    return _cache.get_or_fetch(
        key, lambda: _fetch_virustotal_reputation(target, kind), refresh=refresh
    )
