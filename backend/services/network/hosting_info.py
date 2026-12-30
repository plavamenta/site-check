"""Exact-IP view of the shared IPinfo observation for Network Intelligence."""

import ipaddress

from schemas.api import APIStatus as S

from services.common.api_result import utc_now
from services.common.ipinfo import CACHE_TTL, get_ip_details
from services.common.network import is_public_ip
from services.common.outcomes import failure_code, failure_status, mark_failure


def get_network_hosting_info(address):
    ip = str(ipaddress.ip_address(address))
    if not is_public_ip(ip):
        raise ValueError("Only public IP addresses are supported")

    report = {
        "ip": ip,
        "provider": None,
        "asn": None,
        "source": "IPinfo Lite",
        "checked_at": utc_now(),
        "cache_ttl": CACHE_TTL,
        "cached": False,
        "error": None,
    }
    try:
        details = get_ip_details(ip)
        if not isinstance(details, dict) or details.get("ip") != ip:
            return mark_failure(
                report,
                S.ERROR,
                "INVALID_PROVIDER_RESPONSE",
                "Unexpected IPinfo lookup result",
            )
        report["checked_at"] = details.get("checked_at", report["checked_at"])
        report["cached"] = details.get("cached", False)
        if details.get("error"):
            return mark_failure(
                report,
                failure_status(details),
                failure_code(details) or "PROVIDER_ERROR",
                details["error"],
            )
        for field in ("provider", "asn"):
            value = details.get(field)
            if isinstance(value, str) and value.strip():
                report[field] = value.strip()
        return report
    except (ValueError, TypeError, AttributeError):
        return mark_failure(
            report, S.ERROR, "INVALID_PROVIDER_RESPONSE", "Invalid IPinfo response"
        )
