import os
import requests
from pathlib import Path
from dotenv import load_dotenv
from datetime import datetime, timezone
from collections import OrderedDict
from threading import Lock
from time import monotonic
from copy import deepcopy
from uuid import UUID

load_dotenv(Path(__file__).resolve().parents[1] / ".env")

CACHE_TTL = 20 * 60
CACHE_MAX_ENTRIES = 256
_cache = OrderedDict()
_lock = Lock()


def _fetch(domain):
    base = {
        "source": "urlscan.io",
        "target": domain,
        "checked_at": datetime.now(timezone.utc).isoformat()
    }
    #CEKAM API
    #token = os.getenv("URLSCAN_API_KEY")
    #if not token:
        #return {**base, "status": "error", "error": "urlscan.io API key not configured"}
    ####################################
    #dok ne stigne api
    token = os.getenv("URLSCAN_API_KEY", "").strip()

    headers = {
        "Accept": "application/json",
        "User-Agent": "SiteCheck/1.0"
    }

    if token:
        headers["API-Key"] = token
    ##############################
    try:
        # Cekam api
        """
        response = requests.get(
            "https://urlscan.io/api/v1/search/",
            headers={"API-Key": token, "Accept": "application/json"},
            params={
                "q": f'page.domain.keyword:"{domain}" AND task.visibility:public',
                "size": 50
            },
            timeout=20,
            allow_redirects=False
        )"""
        #################################################
        #dok ne stigne api
        response = requests.get(
            "https://urlscan.io/api/v1/search/",
            headers=headers,
             params={
                "q": (
                    f'page.domain.keyword:"{domain}" '
                    'AND task.visibility:public'
             ),
                "size": 50
            },
            timeout=20,
            allow_redirects=False
        )   
        #######################################################


        if response.status_code == 429:
            return {**base, "status": "rate_limited", "error": "urlscan.io quota reached"}
        if response.status_code in (401, 403):
            return {**base, "status": "error", "error": "urlscan.io API access denied"}
        if response.status_code != 200:
            return {**base, "status": "error", "error": f"urlscan.io returned HTTP {response.status_code}"}

        data = response.json()
        raw = data.get("results")
        if not isinstance(raw, list):
            raise ValueError("Unexpected response")
        scans = []
        for entry in raw[:50]:
            page = entry.get("page") or {}
            task = entry.get("task") or {}
            if task.get("visibility") != "public":
                continue
            verdicts = entry.get("verdicts") or {}
            overall = verdicts.get("overall") or {}
            malicious = overall.get("malicious", verdicts.get("malicious"))
            if type(malicious) is not bool:
                malicious = None
            report_url = None
            try:
                scan_id = str(UUID(str(task.get("uuid") or entry.get("_id"))))
                report_url = f"https://urlscan.io/result/{scan_id}/"
            except (ValueError, AttributeError):
                scan_id = None
            scans.append({
                "id": scan_id,
                "scanned_at": task.get("time"),
                "title": page.get("title"),
                "hostname": page.get("domain"),
                "ip": page.get("ip"),
                "country": page.get("country"),
                "server": page.get("server"),
                "http_status": page.get("status"),
                "malicious": malicious,
                "report_url": report_url
            })
        total = data.get("total")
        if type(total) is not int or total < 0:
            total = None
        return {
            **base,
            "status": "no_data" if not raw else "ok",
            "total_scans": total,
            "total_capped": data.get("has_more") is True,
            "search_date_limit_days": data.get("search_date_limit_days"),
            "returned_count": len(scans),
            "malicious_count": sum(s["malicious"] is True for s in scans),
            "not_flagged_count": sum(s["malicious"] is False for s in scans),
            "unknown_count": sum(s["malicious"] is None for s in scans),
            "latest_scan": scans[0] if scans else None,
            "scans": scans
        }
    except (requests.RequestException, ValueError, TypeError, AttributeError, KeyError):
        return {**base, "status": "error", "error": "urlscan.io lookup failed"}


def get_urlscan_reputation(domain: str, refresh: bool = False):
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
