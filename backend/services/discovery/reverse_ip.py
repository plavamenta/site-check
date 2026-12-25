import os
import requests
import ipaddress

from datetime import datetime, timezone
from services.common import provider_http
from services.common.ttl_cache import TTLCache

from services.common.network import is_public_ip


VIRUSTOTAL_URL = "https://www.virustotal.com/api/v3"

MAX_RESULTS = 40


CACHE = TTLCache(ttl=3600, max_entries=256, cacheable=lambda result: True)


def lookup_domains(address):
    return CACHE.get_or_fetch(address, lambda: _fetch_domains(address))


def _fetch_domains(address):

    api_key = os.getenv("VIRUSTOTAL_API_KEY")

    if not api_key:
        raise ValueError(
            "VirusTotal API key not configured"
        )

    response = provider_http.get(
        f"{VIRUSTOTAL_URL}/ip_addresses/{address}/resolutions",
        headers={
            "x-apikey": api_key,
            "Accept": "application/json"
        },
        params={
            "limit": MAX_RESULTS
        },
        timeout=(5, 20),
        allow_redirects=False
    )

    if response.status_code == 401:
        raise ValueError("Invalid VirusTotal API key")

    if response.status_code == 403:
        raise ValueError("VirusTotal access denied")

    if response.status_code == 404:
        raise ValueError("IP address not found in VirusTotal")

    if response.status_code == 429:
        raise ValueError("VirusTotal API quota exceeded")

    if response.status_code != 200:
        raise ValueError(
            f"VirusTotal returned HTTP {response.status_code}"
        )

    return {**parse_resolutions(response.json()),
            "checked_at": datetime.now(timezone.utc).isoformat()}


def parse_resolutions(data):
    resolutions = {}

    for item in data.get("data", []):

        attributes = item.get("attributes", {})

        hostname = attributes.get("host_name")

        if not hostname:
            continue

        hostname = hostname.lower().rstrip(".")

        timestamp = attributes.get("date")

        existing = resolutions.get(hostname)

        if existing is not None:
            if (timestamp or 0) <= (
                existing["timestamp"] or 0
            ):
                continue

        resolutions[hostname] = {
            "domain": hostname,
            "timestamp": timestamp,
            "resolver": attributes.get("resolver")
        }

    results = sorted(
        resolutions.values(),
        key=lambda item: item["timestamp"] or 0,
        reverse=True
    )

    for item in results:

        timestamp = item.pop("timestamp")

        item["last_seen"] = (
            datetime.fromtimestamp(
                timestamp,
                tz=timezone.utc
            ).isoformat()
            if timestamp else None
        )

    return {
        "resolutions": results,
        "domains": [
            item["domain"]
            for item in results
        ],
        "potentially_truncated": bool(
            data.get("links", {}).get("next")
        ),
        "total_records": data.get("meta", {}).get("count")
    }


def get_reverse_ip(address):

    result = {
        "ip": address,
        "total_found": 0,
        "total_records": None,
        "domains": [],
        "resolutions": [],
        "potentially_truncated": False,
        "source": "VirusTotal",
        "cached": False,
        "error": None
    }

    try:

        ip = ipaddress.ip_address(address)

        if not is_public_ip(address):
            raise ValueError(
                "Non-public IP address"
            )

        lookup = lookup_domains(str(ip))

        result.update(lookup)

        result["total_found"] = len(
            lookup["domains"]
        )

    except requests.Timeout:
        result["error"] = (
            "VirusTotal request timed out"
        )

    except requests.RequestException:
        result["error"] = (
            "VirusTotal connection failed"
        )

    except ValueError as error:
        result["error"] = str(error)

    return result
