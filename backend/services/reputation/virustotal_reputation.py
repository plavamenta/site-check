import os
import base64
import requests
from datetime import datetime, timezone
from urllib.parse import quote

from services.common import provider_http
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
        return {**result, "status": "error",
                "error": "VirusTotal API key not configured"}

    if kind == "url":
        identifier = base64.urlsafe_b64encode(
            target.encode("utf-8")
        ).decode("ascii").rstrip("=")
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
            return {**result, "status": "rate_limited",
                    "error": "VirusTotal API quota reached. Try again later."}
        if response.status_code in (401, 403):
            return {**result, "status": "error",
                    "error": "VirusTotal API access denied"}
        if response.status_code != 200:
            return {**result, "status": "error",
                    "error": f"VirusTotal returned HTTP {response.status_code}"}

        attrs = response.json()["data"]["attributes"]
        stats = attrs.get("last_analysis_stats")
        if not isinstance(stats, dict) or not stats:
            return {**result, "status": "no_data"}

        engines = []
        for name, item in (attrs.get("last_analysis_results") or {}).items():
            engines.append({
                "engine": item.get("engine_name") or name,
                "category": item.get("category"),
                "result": item.get("result"),
            })

        order = {"malicious": 0, "suspicious": 1, "harmless": 2,
                 "undetected": 3}
        engines.sort(key=lambda item: (
            order.get(item["category"], 4), item["engine"].lower()
        ))

        total = sum(v for v in stats.values()
                    if type(v) is int and v >= 0)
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
            "categories": attrs.get("categories") or {},
            "tags": attrs.get("tags") or [],
            "last_analysis_date": attrs.get("last_analysis_date"),
            "final_url": attrs.get("last_final_url") if kind == "url" else None,
        }

    except requests.Timeout:
        return {**result, "status": "error", "error": "VirusTotal lookup timed out"}
    except (requests.RequestException, ValueError, KeyError, TypeError, AttributeError):
        return {**result, "status": "error", "error": "VirusTotal lookup failed"}

_cache = create_reputation_cache()


def get_virustotal_reputation(target: str, kind: str = "domain", refresh: bool = False):
    key = (kind, target)
    return _cache.get_or_fetch(
        key,
        lambda: _fetch_virustotal_reputation(target, kind),
        refresh=refresh
    )
