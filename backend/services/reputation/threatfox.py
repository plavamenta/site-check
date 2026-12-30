"""Read-only ThreatFox IOC search; never contact or expand returned indicators."""

import ipaddress
import os
import re
from datetime import datetime, timezone
from urllib.parse import urlsplit

import requests

from schemas.api import APIStatus as S
from services.common import provider_http
from services.common.domains import DOMAIN_PATTERN
from services.common.outcomes import http_failure, json_object, mark_failure
from services.reputation.cache import create_reputation_cache

API_URL = "https://threatfox-api.abuse.ch/api/v1/"
MAX_IOCS = 100
_cache = create_reputation_cache(("ok", "no_data", "partial"))


def clean_text(value, limit=256):
    if not isinstance(value, str):
        return None
    value = "".join(char for char in value if char.isprintable()).strip()
    return value[:limit] or None


def parse_date(value):
    """ThreatFox dates are UTC; reject invalid timestamps, never substitute lookup time."""
    if not isinstance(value, str):
        return None
    try:
        date = datetime.fromisoformat(
            value.strip().removesuffix(" UTC").replace("Z", "+00:00")
        )
        return (
            date.replace(tzinfo=timezone.utc)
            if date.tzinfo is None
            else date.astimezone(timezone.utc)
        ).isoformat()
    except (ValueError, OverflowError):
        return None


def canonical_host(host):
    if not isinstance(host, str) or "%" in host:
        return None
    try:
        return str(ipaddress.ip_address(host))
    except ValueError:
        host = host.lower().rstrip(".")
        return host if DOMAIN_PATTERN.fullmatch(host) else None


def defang(value):
    return (
        value.replace("https://", "hxxps://")
        .replace("http://", "hxxp://")
        .replace(".", "[.]")
    )


def matching_indicator(raw, ioc_type, target):
    """Validate exact target associations, preserving an IP endpoint's port."""
    if (
        not isinstance(raw, str)
        or not 1 <= len(raw) <= 2048
        or any(ord(char) <= 32 or ord(char) == 127 for char in raw)
    ):
        return None
    if ioc_type == "domain":
        host = canonical_host(raw)
        return defang(host) if host == target else None
    if ioc_type == "ip:port":
        try:
            host, port = raw.rsplit(":", 1)
            address = str(ipaddress.ip_address(host.strip("[]")))
            if (
                address != target
                or "%" in host
                or not port.isascii()
                or not port.isdigit()
                or not 1 <= int(port) <= 65535
            ):
                return None
            return defang(
                f"[{address}]:{int(port)}"
                if ":" in address
                else f"{address}:{int(port)}"
            )
        except (ValueError, OverflowError):
            return None
    if ioc_type == "url":
        try:
            parsed = urlsplit(raw)
            if (
                parsed.scheme not in ("http", "https")
                or parsed.username is not None
                or parsed.password is not None
                or canonical_host(parsed.hostname) != target
            ):
                return None
            port = parsed.port
            hostname = f"[{target}]" if ":" in target else target
            authority = hostname + (f":{port}" if port is not None else "")
            # Do not expose credential-like query parameters or fragments.
            return defang(f"{parsed.scheme}://{authority}{parsed.path or '/'}")
        except ValueError:
            return None
    return None


def parse_iocs(rows, target):
    iocs = []
    skipped = 0
    seen = set()
    for raw in rows[:MAX_IOCS]:
        if not isinstance(raw, dict):
            skipped += 1
            continue
        kind = raw.get("ioc_type")
        indicator = matching_indicator(raw.get("ioc"), kind, target)
        identifier = raw.get("id")
        identifier = (
            str(identifier) if type(identifier) is int else clean_text(identifier, 32)
        )
        if indicator is None or identifier is None:
            skipped += 1
            continue
        if identifier in seen:
            continue
        seen.add(identifier)
        confidence = raw.get("confidence_level")
        if type(confidence) is not int or not 0 <= confidence <= 100:
            confidence = None
        tags = raw.get("tags")
        iocs.append(
            {
                "id": identifier,
                "indicator": indicator,
                "ioc_type": kind,
                "threat_type": clean_text(raw.get("threat_type")),
                "malware": clean_text(raw.get("malware_printable"))
                or clean_text(raw.get("malware")),
                "confidence_level": confidence,
                "first_seen": parse_date(raw.get("first_seen")),
                "last_seen": parse_date(raw.get("last_seen")),
                "tags": [tag for value in tags[:20] if (tag := clean_text(value, 80))]
                if isinstance(tags, list)
                else [],
            }
        )
    iocs.sort(
        key=lambda item: (item["last_seen"] or item["first_seen"] or "", item["id"]),
        reverse=True,
    )
    return iocs, skipped


def _fetch(target, kind):
    result = {
        "source": "ThreatFox",
        "target": target,
        "kind": kind,
        "checked_at": datetime.now(timezone.utc).isoformat(),
        "returned_count": 0,
        "skipped_count": 0,
        "truncated": False,
        "iocs": [],
        "error": None,
        "warnings": [],
        "provider_status": None,
    }
    token = os.getenv("THREATFOX_API_KEY")
    if not token:
        return mark_failure(
            {**result, "status": "error"},
            S.UNAVAILABLE,
            "NOT_CONFIGURED",
            "ThreatFox API key not configured",
        )

    try:
        response = provider_http.post(
            API_URL,
            headers={"Auth-Key": token, "Accept": "application/json"},
            json={"query": "search_ioc", "search_term": target, "exact_match": True},
            timeout=15,
            allow_redirects=False,
        )
        if response.status_code == 429:
            return mark_failure(
                {**result, "status": "rate_limited"},
                S.RATE_LIMITED,
                "PROVIDER_RATE_LIMIT",
                "ThreatFox API quota reached",
            )
        if response.status_code in (401, 403):
            return mark_failure(
                {**result, "status": "error"},
                S.BLOCKED,
                "PROVIDER_ACCESS_DENIED",
                "ThreatFox API access denied",
            )
        if response.status_code != 200:
            return mark_failure(
                {**result, "status": "error"},
                http_failure(response.status_code),
                "PROVIDER_HTTP_ERROR",
                f"ThreatFox returned HTTP {response.status_code}",
            )

        data = json_object(response)
        if not isinstance(data, dict):
            raise ValueError("Unexpected response")
        status = data.get("query_status")
        # Keep only a bounded status token, never arbitrary provider messages.
        if isinstance(status, str) and re.fullmatch(r"[a-zA-Z0-9_]{1,64}", status):
            result["provider_status"] = status
        if status == "illegal_search_term":
            message = (
                "ThreatFox rejected this search term. No IOC verdict was returned."
            )
            if kind == "domain":
                message += " You can check a discovered public IP instead."
            return {**result, "status": "blocked", "error": message}
        if status in ("no_result", "no_results"):
            return {**result, "status": "no_data"}
        rows = data.get("data")
        if status != "ok" or not isinstance(rows, list):
            return mark_failure(
                {**result, "status": "error"},
                S.UNAVAILABLE,
                "INVALID_PROVIDER_RESPONSE",
                "ThreatFox lookup failed: unexpected provider response",
            )

        iocs, skipped = parse_iocs(rows, target)
        warnings = []
        truncated = len(rows) > MAX_IOCS
        if truncated:
            warnings.append("Only the first 100 ThreatFox records were inspected.")
        if skipped:
            warnings.append(
                "Malformed or out-of-target ThreatFox records were excluded."
            )
        return {
            **result,
            "status": "partial" if warnings else "ok" if iocs else "no_data",
            "iocs": iocs,
            "returned_count": len(iocs),
            "skipped_count": skipped,
            "truncated": truncated,
            "warnings": warnings,
        }
    except requests.Timeout:
        return mark_failure(
            {**result, "status": "error"},
            S.UNAVAILABLE,
            "PROVIDER_TIMEOUT",
            "ThreatFox lookup timed out",
        )
    except requests.RequestException:
        return mark_failure(
            {**result, "status": "error"},
            S.UNAVAILABLE,
            "PROVIDER_CONNECTION",
            "ThreatFox lookup failed",
        )
    except (ValueError, TypeError, AttributeError):
        return mark_failure(
            {**result, "status": "error"},
            S.ERROR,
            "INVALID_PROVIDER_RESPONSE",
            "ThreatFox returned an invalid response",
        )


def get_threatfox_reputation(target, kind, refresh=False):
    return _cache.get_or_fetch(
        (kind, target), lambda: _fetch(target, kind), refresh=refresh
    )
