"""On-demand, exact-IP IPinfo observations for Infrastructure Mapping."""

import ipaddress
from datetime import datetime, timezone
from threading import BoundedSemaphore

from services.common.network import is_public_ip
from services.common.ttl_cache import TTLCache
from services.domain.hosting_info import get_ip_details


CACHE_TTL = 900
CACHE = TTLCache(
    ttl=CACHE_TTL,
    max_entries=512,
    cacheable=lambda report: not report["error"],
)
WORKERS = BoundedSemaphore(4)


def fetch_hosting_info(address):
    report = {
        "ip": address,
        "provider": None,
        "asn": None,
        "source": "IPinfo Lite",
        "checked_at": datetime.now(timezone.utc).isoformat(),
        "cache_ttl": CACHE_TTL,
        "error": None,
    }

    if not WORKERS.acquire(blocking=False):
        report["error"] = "IPinfo lookups are busy. Try again later."
        return report

    try:
        details = get_ip_details(address)
        if not isinstance(details, dict) or details.get("ip") != address:
            report["error"] = "Unexpected IPinfo lookup result"
            return report

        error = details.get("error")
        if error:
            report["error"] = str(error)
            return report

        for field in ("provider", "asn"):
            value = details.get(field)
            if isinstance(value, str) and value.strip():
                report[field] = value.strip()
        return report
    except (ValueError, TypeError, AttributeError):
        report["error"] = "Invalid IPinfo response"
        return report
    finally:
        WORKERS.release()


def get_network_hosting_info(address):
    ip = str(ipaddress.ip_address(address))
    if not is_public_ip(ip):
        raise ValueError("Only public IP addresses are supported")

    return CACHE.get_or_fetch(ip, lambda: fetch_hosting_info(ip))
