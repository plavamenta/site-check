"""Passive historical hostname/IP observations from the VirusTotal relationship."""

import ipaddress
import os
from datetime import datetime, timezone

from schemas.api import APIStatus as S
from services.common.api_result import response
from services.common.ttl_cache import TTLCache
from services.domain.history_client import HistoryProviderError, fetch_history_json

SOURCE = "VirusTotal"
BASE = "https://www.virustotal.com/api/v3/domains"
PAGE_LIMIT = 40
MAX_BYTES = 2 * 1024 * 1024
CACHE = TTLCache(
    ttl=1200,
    max_entries=128,
    cacheable=lambda result: (
        result["status"] in {"ok", "no_data"}
        or (
            result["status"] == "partial"
            and result["data"]["potentially_truncated"]
            and result["data"]["malformed_count"] == 0
        )
    ),
)


def empty_data(domain):
    return {
        "domain": domain,
        "resolutions": [],
        "unique_ips": 0,
        "total_returned": 0,
        "provider_total": None,
        "potentially_truncated": False,
        "malformed_count": 0,
    }


def parse_resolutions(raw, domain):
    if not isinstance(raw, dict) or not isinstance(raw.get("data"), list):
        raise HistoryProviderError(
            S.ERROR, "Unexpected VirusTotal resolution response."
        )
    data = empty_data(domain)
    records = {}
    for item in raw["data"]:
        attributes = item.get("attributes") if isinstance(item, dict) else None
        if not isinstance(attributes, dict):
            data["malformed_count"] += 1
            continue
        host = attributes.get("host_name")
        value = attributes.get("ip_address")
        date = attributes.get("date")
        if not isinstance(host, str) or host.lower().rstrip(".") != domain:
            data["malformed_count"] += 1
            continue
        if not isinstance(value, str) or "%" in value or type(date) is not int:
            data["malformed_count"] += 1
            continue
        try:
            ip = ipaddress.ip_address(value)
            observed_at = datetime.fromtimestamp(date, timezone.utc).isoformat()
        except (ValueError, OverflowError, OSError):
            data["malformed_count"] += 1
            continue
        provider = attributes.get("resolver")
        if not isinstance(provider, str) or not provider.strip():
            provider = None
        else:
            provider = provider.strip()[:100]
        key = (str(ip), date, provider)
        records[key] = {
            "ip": str(ip),
            "version": ip.version,
            "observed_at": observed_at,
            "resolver": provider,
        }

    ordered = sorted(
        records.values(), key=lambda row: (row["observed_at"], row["ip"]), reverse=True
    )
    data["resolutions"] = ordered[:PAGE_LIMIT]
    data["total_returned"] = len(data["resolutions"])
    data["unique_ips"] = len({row["ip"] for row in data["resolutions"]})
    meta = raw.get("meta")
    total = meta.get("count") if isinstance(meta, dict) else None
    data["provider_total"] = total if type(total) is int and total >= 0 else None
    links = raw.get("links")
    data["potentially_truncated"] = (
        bool(isinstance(links, dict) and links.get("next"))
        or len(ordered) > PAGE_LIMIT
        or (
            data["provider_total"] is not None
            and data["provider_total"] > len(raw["data"])
        )
    )
    return data


def fetch_dns_history(domain):
    data = empty_data(domain)
    token = os.getenv("VIRUSTOTAL_API_KEY")
    if not token:
        return response(
            domain,
            SOURCE,
            data,
            S.UNAVAILABLE,
            message="VirusTotal API key not configured.",
            cached=False,
        )
    try:
        raw = fetch_history_json(
            f"{BASE}/{domain}/resolutions",
            SOURCE,
            params={"limit": PAGE_LIMIT},
            headers={"x-apikey": token},
            max_bytes=MAX_BYTES,
            not_found_empty=True,
        )
        if raw is None:
            return response(domain, SOURCE, data, S.NO_DATA, cached=False)
        data = parse_resolutions(raw, domain)
    except HistoryProviderError as error:
        return response(
            domain, SOURCE, data, error.status, message=str(error), cached=False
        )

    warnings = []
    if data["potentially_truncated"]:
        warnings.append(
            "VirusTotal has additional observations; only one bounded provider page is shown."
        )
    if data["malformed_count"]:
        warnings.append(
            f"{data['malformed_count']} invalid or mismatched provider entries were omitted."
        )
    if data["malformed_count"] and not data["resolutions"]:
        status = S.ERROR
    elif warnings:
        status = S.PARTIAL
    else:
        status = S.OK if data["resolutions"] else S.NO_DATA
    return response(domain, SOURCE, data, status, warnings=warnings, cached=False)


def get_dns_history(domain, refresh=False):
    return CACHE.get_or_fetch(
        domain, lambda: fetch_dns_history(domain), refresh=refresh
    )
