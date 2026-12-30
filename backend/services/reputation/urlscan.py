import os
import requests
from datetime import datetime, timezone
from uuid import UUID

from services.common import provider_http
from services.reputation.cache import create_reputation_cache

_cache = create_reputation_cache()


def _fetch(domain):
    base = {
        "source": "urlscan.io",
        "target": domain,
        "checked_at": datetime.now(timezone.utc).isoformat()
    }
    
    token = os.getenv("URLSCAN_API_KEY")
    if not token:
        return {**base, "status": "error", "error": "urlscan.io API key not configured"}
  
    try:
        
        response = provider_http.get(
            "https://urlscan.io/api/v1/search/",
            headers={"API-Key": token, "Accept": "application/json"},
            params={
                "q": f'page.domain.keyword:"{domain}" AND task.visibility:public',
                "size": 50
            },
            timeout=20,
            allow_redirects=False
        )
        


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
                "categories": [value[:80] for value in (
                    overall.get("categories") if isinstance(overall.get("categories"), list) else []
                )[:20] if isinstance(value, str)],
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
    return _cache.get_or_fetch(domain, lambda: _fetch(domain), refresh=refresh)
