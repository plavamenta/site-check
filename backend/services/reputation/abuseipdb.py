import os
import ipaddress
import requests
from pathlib import Path
from dotenv import load_dotenv
from datetime import datetime, timezone

from services.reputation.cache import ReputationCache

load_dotenv(Path(__file__).resolve().parents[2] / ".env")

_cache = ReputationCache(cacheable_statuses=("ok",))


def _fetch(ip):
    result = {"source": "AbuseIPDB", "ip": ip, "checked_at": datetime.now(timezone.utc).isoformat()}
    token = os.getenv("ABUSEIPDB_API_KEY")
    if not token:
        return {**result, "status": "error", "error": "AbuseIPDB API key not configured"}
    try:
        response = requests.get(
            "https://api.abuseipdb.com/api/v2/check",
            headers={"Key": token, "Accept": "application/json"},
            params={"ipAddress": ip, "maxAgeInDays": 90, "verbose": ""},
            timeout=15,
            allow_redirects=False
        )
        if response.status_code == 429:
            return {**result, "status": "rate_limited", "error": "AbuseIPDB API quota reached"}
        if response.status_code in (401, 403):
            return {**result, "status": "error", "error": "AbuseIPDB API access denied"}
        if response.status_code != 200:
            return {**result, "status": "error", "error": f"AbuseIPDB returned HTTP {response.status_code}"}
        data = response.json()["data"]
        if not isinstance(data, dict):
            raise ValueError()
        score = data.get("abuseConfidenceScore")
        if type(score) is not int or not 0 <= score <= 100:
            score = None
        reports = [{"reported_at": item.get("reportedAt"), "categories": item.get("categories") or [], "country": item.get("reporterCountryCode")} for item in (data.get("reports") or []) if isinstance(item, dict)]
        reports.sort(key=lambda item: item["reported_at"] or "", reverse=True)
        return {
            **result, "status": "ok",
            "abuse_confidence_score": score,
            "total_reports": data.get("totalReports"),
            "distinct_reporters": data.get("numDistinctUsers"),
            "last_reported_at": data.get("lastReportedAt"),
            "isp": data.get("isp"),
            "country": data.get("countryName") or data.get("countryCode"),
            "usage_type": data.get("usageType"),
            "is_tor": data.get("isTor"),
            "is_whitelisted": data.get("isWhitelisted"),
            "reports": reports[:50],
            "reporting_days": 90
        }
    except (requests.RequestException, ValueError, KeyError, TypeError):
        return {**result, "status": "error", "error": "AbuseIPDB lookup failed"}


def get_abuseipdb_reputation(ip: str, refresh: bool = False):
    address = ipaddress.ip_address(ip)
    if not address.is_global or address.is_multicast:
        raise ValueError("Only public unicast addresses are supported")
    ip = str(address)
    return _cache.get_or_fetch(ip, lambda: _fetch(ip), refresh=refresh)
