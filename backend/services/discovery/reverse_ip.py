"""Paged passive DNS evidence; verification is a separate, explicit DNS check."""

import ipaddress
import os
import re
from datetime import datetime, timezone
from urllib.parse import parse_qs, unquote, urlsplit

import requests

from schemas.api import APIStatus as S
from services.common import provider_http
from services.common.domains import DOMAIN_PATTERN
from services.common.network import is_public_ip
from services.common.outcomes import (
    ServiceFailure,
    http_failure,
    json_object,
    mark_failure,
)
from services.common.ttl_cache import TTLCache

VIRUSTOTAL_URL = "https://www.virustotal.com/api/v3"
MAX_RESULTS = 40
CURSOR_PATTERN = r"^[!-~]{1,2048}$"
CACHE = TTLCache(ttl=3600, max_entries=256, cacheable=lambda result: True)


def valid_cursor(cursor):
    return isinstance(cursor, str) and re.fullmatch(CURSOR_PATTERN, cursor) is not None


def lookup_domains(address, cursor=None):
    return CACHE.get_or_fetch(
        (address, cursor), lambda: _fetch_domains(address, cursor)
    )


def _fetch_domains(address, cursor=None):
    api_key = os.getenv("VIRUSTOTAL_API_KEY")
    if not api_key:
        raise ServiceFailure(
            "VirusTotal API key not configured", S.UNAVAILABLE, "NOT_CONFIGURED"
        )

    params = {"limit": MAX_RESULTS}
    if cursor is not None:
        params["cursor"] = cursor
    response = provider_http.get(
        f"{VIRUSTOTAL_URL}/ip_addresses/{address}/resolutions",
        headers={"x-apikey": api_key, "Accept": "application/json"},
        params=params,
        timeout=(5, 20),
        allow_redirects=False,
    )
    errors = {
        401: "Invalid VirusTotal API key",
        403: "VirusTotal access denied",
        404: (
            "IP address not found in VirusTotal"
            if cursor is None
            else "VirusTotal continuation unavailable. Start a new lookup."
        ),
        429: "VirusTotal API quota exceeded",
    }
    if response.status_code == 404 and cursor is None:
        raise ServiceFailure(
            "IP address not found in VirusTotal", S.NO_DATA, "NOT_FOUND"
        )
    if response.status_code != 200:
        raise ServiceFailure(
            errors.get(
                response.status_code, f"VirusTotal returned HTTP {response.status_code}"
            ),
            S.UNAVAILABLE
            if response.status_code == 404
            else http_failure(response.status_code),
            "PROVIDER_HTTP_ERROR",
        )

    return {
        **parse_resolutions(json_object(response), address, cursor),
        "checked_at": datetime.now(timezone.utc).isoformat(),
    }


def next_page(data, address, cursor):
    links = data.get("links")
    meta = data.get("meta")
    link = links.get("next") if isinstance(links, dict) else None
    candidate = meta.get("cursor") if isinstance(meta, dict) else None
    more = bool(link or candidate)
    # Never follow a provider-supplied URL: only extract a cursor for the fixed endpoint.
    if not valid_cursor(candidate) and isinstance(link, str):
        try:
            parsed = urlsplit(link)
            if (
                parsed.scheme == "https"
                and parsed.netloc == "www.virustotal.com"
                and unquote(parsed.path)
                == f"/api/v3/ip_addresses/{address}/resolutions"
            ):
                values = parse_qs(parsed.query, max_num_fields=16).get("cursor", [])
                candidate = values[0] if len(values) == 1 else None
        except ValueError:
            candidate = None
    if not valid_cursor(candidate) or candidate == cursor:
        candidate = None
    return more, candidate


def parse_resolutions(data, address, cursor=None):
    if not isinstance(data, dict) or not isinstance(data.get("data"), list):
        raise ValueError("Invalid VirusTotal resolution response")
    resolutions = {}
    skipped = 0
    for item in data["data"]:
        attributes = item.get("attributes") if isinstance(item, dict) else None
        hostname = attributes.get("host_name") if isinstance(attributes, dict) else None
        hostname = hostname.lower().rstrip(".") if isinstance(hostname, str) else ""
        if not DOMAIN_PATTERN.fullmatch(hostname):
            skipped += 1
            continue

        timestamp = attributes.get("date")
        last_seen = None
        if timestamp is not None:
            try:
                if type(timestamp) is not int:
                    raise ValueError("Invalid date")
                last_seen = datetime.fromtimestamp(
                    timestamp, tz=timezone.utc
                ).isoformat()
            except (ValueError, OverflowError, OSError):
                skipped += 1
        existing = resolutions.get(hostname)
        if existing is not None and (last_seen or "") <= (existing["last_seen"] or ""):
            continue
        resolver = attributes.get("resolver")
        resolutions[hostname] = {
            "domain": hostname,
            "last_seen": last_seen,
            "resolver": resolver if isinstance(resolver, str) else None,
        }

    results = sorted(
        resolutions.values(),
        key=lambda row: (row["last_seen"] or "", row["domain"]),
        reverse=True,
    )
    more, next_cursor = next_page(data, address, cursor)
    meta = data.get("meta")
    count = meta.get("count") if isinstance(meta, dict) else None
    return {
        "resolutions": results,
        "domains": [item["domain"] for item in results],
        "potentially_truncated": more,
        "next_cursor": next_cursor,
        "skipped_records": skipped,
        "total_records": count if type(count) is int and count >= 0 else None,
    }


def get_reverse_ip(address, cursor=None):
    result = {
        "ip": address,
        "total_found": 0,
        "total_records": None,
        "domains": [],
        "resolutions": [],
        "potentially_truncated": False,
        "next_cursor": None,
        "skipped_records": 0,
        "source": "VirusTotal",
        "cached": False,
        "error": None,
    }
    try:
        ip = ipaddress.ip_address(address)
        if not is_public_ip(address):
            raise ServiceFailure(
                "Non-public IP address", S.BLOCKED, "DESTINATION_BLOCKED"
            )
        if cursor is not None and not valid_cursor(cursor):
            raise ServiceFailure(
                "Invalid continuation cursor", S.ERROR, "INVALID_CURSOR"
            )
        lookup = lookup_domains(str(ip), cursor)
        result.update(lookup)
        result["total_found"] = len(lookup["domains"])
    except ServiceFailure as error:
        if error.status != S.NO_DATA:
            result = mark_failure(result, error.status, error.code, str(error))
    except requests.Timeout:
        result = mark_failure(
            result, S.UNAVAILABLE, "PROVIDER_TIMEOUT", "VirusTotal request timed out"
        )
    except requests.RequestException:
        result = mark_failure(
            result, S.UNAVAILABLE, "PROVIDER_CONNECTION", "VirusTotal connection failed"
        )
    except ValueError:
        result = mark_failure(
            result,
            S.ERROR,
            "INVALID_PROVIDER_RESPONSE",
            "Invalid VirusTotal resolution response",
        )
    return result


def cached_page(address, cursor=None):
    """Only previously returned evidence can be DNS-verified via reverse IP."""
    return CACHE.get_if_present((address, cursor))


def association_for(address, row):
    """A negative association requires complete DNS evidence."""
    target = ipaddress.ip_address(address)
    if any(
        ipaddress.ip_address(value) == target for value in row["ipv4"] + row["ipv6"]
    ):
        return "match"
    if row["errors"]:
        return "inconclusive"
    if row["status"] == "Resolved":
        return "different_ip"
    if row["status"] in {"NXDOMAIN", "No A/AAAA"}:
        return "not_resolved"
    return "inconclusive"
