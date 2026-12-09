import os
import requests
from pathlib import Path
from dotenv import load_dotenv
from datetime import datetime, timezone
from collections import OrderedDict
from threading import Lock
from time import monotonic
from copy import deepcopy

load_dotenv(Path(__file__).resolve().parents[2] / ".env")

CACHE_TTL = 20 * 60
CACHE_MAX_ENTRIES = 256
_cache = OrderedDict()
_lock = Lock()


def _fetch(domain):
    result = {
        "source": "URLhaus",
        "target": domain,
        "checked_at": datetime.now(timezone.utc).isoformat()
    }
    token = os.getenv("URLHAUS_API_KEY")
    if not token:
        return {**result, "status": "error", "error": "URLhaus API key not configured"}

    try:
        response = requests.post(
            "https://urlhaus-api.abuse.ch/v1/host/",
            headers={"Auth-Key": token, "Accept": "application/json"},
            data={"host": domain},
            timeout=15,
            allow_redirects=False
        )
        if response.status_code == 429:
            return {**result, "status": "rate_limited", "error": "URLhaus quota reached"}
        if response.status_code in (401, 403):
            return {**result, "status": "error", "error": "URLhaus API access denied"}
        if response.status_code != 200:
            return {**result, "status": "error", "error": f"URLhaus returned HTTP {response.status_code}"}

        data = response.json()
        query_status = data.get("query_status")
        if query_status == "no_results":
            return {**result, "status": "no_data", "url_count": 0, "urls": []}
        if query_status != "ok":
            return {**result, "status": "error", "error": f"URLhaus lookup failed: {query_status}"}

        urls = []
        for item in (data.get("urls") or [])[:100]:
            if not isinstance(item, dict):
                continue
            # Render indicators as inert, defanged text.
            url = str(item.get("url") or "").replace("http://", "hxxp://").replace("https://", "hxxps://").replace(".", "[.]")
            urls.append({
                "id": item.get("id"),
                "url": url,
                "status": item.get("url_status"),
                "date_added": item.get("date_added"),
                "threat": item.get("threat"),
                "tags": item.get("tags") or []
            })
        count = int(data["url_count"]) if data.get("url_count") is not None else None
        return {
            **result,
            "status": "ok",
            "first_seen": data.get("firstseen"),
            "url_count": count,
            "returned_count": len(urls),
            "online_count": sum(u["status"] == "online" for u in urls),
            "offline_count": sum(u["status"] == "offline" for u in urls),
            "unknown_count": sum(u["status"] not in ("online", "offline") for u in urls),
            "blacklists": data.get("blacklists") or {},
            "urls": urls
        }
    except (requests.RequestException, ValueError, TypeError, AttributeError, KeyError):
        return {**result, "status": "error", "error": "URLhaus lookup failed"}


def get_urlhaus_reputation(domain: str, refresh: bool = False):
    domain = domain.lower().strip().rstrip(".")
    with _lock:
        now = monotonic()
        for key, (expires, _) in list(_cache.items()):
            if expires <= now:
                del _cache[key]
        if not refresh and domain in _cache:
            _cache.move_to_end(domain)
            return {**deepcopy(_cache[domain][1]), "cached": True}
        result = _fetch(domain)
        if result["status"] in ("ok", "no_data"):
            _cache[domain] = (monotonic() + CACHE_TTL, deepcopy(result))
            _cache.move_to_end(domain)
            while len(_cache) > CACHE_MAX_ENTRIES:
                _cache.popitem(last=False)
        return {**result, "cached": False}

