"""Read-only BGP network information from RIPEstat."""

import ipaddress
import re
from datetime import datetime, timezone
from threading import BoundedSemaphore

import requests

from schemas.api import APIStatus as S
from services.common import provider_http
from services.common.network import is_public_ip
from services.common.outcomes import http_failure, json_object, mark_failure
from services.common.ttl_cache import TTLCache

RIPESTAT_URL = "https://stat.ripe.net/data/network-info/data.json"
CACHE_TTL = 900
WORKERS = BoundedSemaphore(4)

CACHE = TTLCache(
    ttl=CACHE_TTL,
    max_entries=512,
    cacheable=lambda report: report["status"] in {"observed", "not_observed"},
)


def new_report(address):
    return {
        "ip": address,
        "status": "unavailable",
        "prefix": None,
        "prefix_length": None,
        "address_family": ipaddress.ip_address(address).version,
        "address_count": None,
        "origin_asns": [],
        "source": "RIPEstat / RIPE RIS",
        "checked_at": datetime.now(timezone.utc).isoformat(),
        "cache_ttl": CACHE_TTL,
        "error": None,
    }


def normalize_asns(values):
    if not isinstance(values, list):
        raise ValueError("Invalid ASN list")

    numbers = set()
    for value in values:
        if isinstance(value, bool) or not isinstance(value, (int, str)):
            raise ValueError("Invalid ASN")
        text = str(value).strip().upper()
        if not re.fullmatch(r"(?:AS)?[0-9]{1,10}", text):
            raise ValueError("Invalid ASN")
        number = int(text.removeprefix("AS"))
        if not 1 <= number <= 4294967295:
            raise ValueError("ASN out of range")
        numbers.add(number)

    return [f"AS{number}" for number in sorted(numbers)]


def parse_network_info(address, payload):
    """Validate upstream fields before using them in the report."""
    report = new_report(address)

    if not isinstance(payload, dict):
        raise ValueError("Invalid RIPEstat response")

    if payload.get("status") != "ok":
        report = mark_failure(
            report,
            S.UNAVAILABLE,
            "PROVIDER_REJECTED",
            "RIPEstat could not complete the lookup",
        )
        return report

    data = payload.get("data")
    if not isinstance(data, dict) or "prefix" not in data or "asns" not in data:
        raise ValueError("Missing routing fields")

    prefix = data["prefix"]
    asns = normalize_asns(data["asns"])

    if prefix in (None, "") and not asns:
        report["status"] = "not_observed"
        return report

    if not isinstance(prefix, str) or not prefix or "/" not in prefix or not asns:
        raise ValueError("Incomplete routing information")

    network = ipaddress.ip_network(prefix, strict=True)
    ip = ipaddress.ip_address(address)
    if network.version != ip.version or ip not in network:
        raise ValueError("Prefix does not contain the requested IP")

    report.update(
        {
            "status": "observed",
            "prefix": str(network),
            "prefix_length": network.prefixlen,
            # String to preserve exact large IPv6 counts in JavaScript.
            "address_count": str(network.num_addresses),
            "origin_asns": asns,
        }
    )
    return report


def fetch_bgp_info(address):
    report = new_report(address)

    if not WORKERS.acquire(blocking=False):
        report = mark_failure(
            report, S.UNAVAILABLE, "BUSY", "BGP lookups are busy. Try again later."
        )
        return report

    try:
        response = provider_http.get(
            RIPESTAT_URL,
            params={"resource": address, "sourceapp": "sitecheck"},
            headers={"Accept": "application/json"},
            timeout=(3, 6),
            allow_redirects=False,
        )

        if response.status_code == 429:
            report = mark_failure(
                report,
                S.RATE_LIMITED,
                "PROVIDER_RATE_LIMIT",
                "RIPEstat rate limit exceeded",
            )
        elif response.status_code != 200:
            report = mark_failure(
                report,
                http_failure(response.status_code),
                "PROVIDER_HTTP_ERROR",
                f"RIPEstat returned HTTP {response.status_code}",
            )
        else:
            return parse_network_info(address, json_object(response))

    except requests.Timeout:
        report = mark_failure(
            report, S.UNAVAILABLE, "PROVIDER_TIMEOUT", "RIPEstat lookup timed out"
        )
    except (ValueError, TypeError):
        report = mark_failure(
            report,
            S.ERROR,
            "INVALID_PROVIDER_RESPONSE",
            "Invalid or incomplete RIPEstat response",
        )
    except requests.RequestException:
        report = mark_failure(
            report,
            S.UNAVAILABLE,
            "PROVIDER_CONNECTION",
            "Unable to connect to RIPEstat",
        )
    finally:
        WORKERS.release()

    return report


def get_bgp_info(address):
    ip = str(ipaddress.ip_address(address))
    if not is_public_ip(ip):
        raise ValueError("Only public IP addresses are supported")

    return CACHE.get_or_fetch(ip, lambda: fetch_bgp_info(ip))
