"""Manual provider lookups, restricted to a recent extraction snapshot.

Only fixed provider APIs are contacted. Never resolve, visit, scan or upload
a candidate through SiteCheck. External providers have their own data policies.
"""

import hashlib
import re
import uuid
from datetime import datetime, timezone
from urllib.parse import urlsplit

from schemas.api import APIStatus
from services.common.api_result import response
from services.common.network import is_public_ip
from services.common.outcomes import failure_code
from services.common.ttl_cache import TTLCache
from services.reputation.abuseipdb import get_abuseipdb_reputation
from services.reputation.outcomes import reputation_outcome
from services.reputation.threatfox import get_threatfox_reputation
from services.reputation.urlhaus import get_urlhaus_reputation
from services.reputation.virustotal_reputation import get_virustotal_reputation
from services.threat_hunting.ioc_extraction import defang_host, host_identity, parse_url

SNAPSHOT_TTL = 20 * 60
_snapshots = TTLCache(
    ttl=SNAPSHOT_TTL, max_entries=64, cacheable=bool, mark_cached=False
)
PROVIDERS = {
    "domain": ["VirusTotal", "ThreatFox", "URLhaus"],
    "ip": ["VirusTotal", "AbuseIPDB", "ThreatFox"],
    "url": ["VirusTotal"],
    "hash": ["VirusTotal"],
}
HASH_LENGTH = {"md5": 32, "sha1": 40, "sha256": 64}


def refang_host(value):
    return value.replace("[.]", ".").replace("[:]", ":")


def public_host(value):
    identity = host_identity(value, literal=True)
    if identity is None:
        return None
    kind, host, scope = identity
    if kind == "domain" and scope == "unresolved":
        return kind, host
    if kind in {"ipv4", "ipv6"} and is_public_ip(host):
        return kind, host
    return None


def eligible_target(item):
    """Return (lookup kind, canonical target, refusal reason)."""
    kind, value = item["type"], item["value"]
    if item.get("redacted"):
        return None, None, "Redacted indicator is not an exact lookup target."
    if kind in HASH_LENGTH:
        if re.fullmatch(r"[a-f0-9]{" + str(HASH_LENGTH[kind]) + r"}", value):
            return "hash", value, None
    elif kind in {"domain", "ipv4", "ipv6"}:
        identity = public_host(refang_host(value))
        if identity and identity[0] == kind and defang_host(identity[1]) == value:
            return ("domain" if kind == "domain" else "ip"), identity[1], None
        return None, None, "Non-public, special-use or unrecognized hostname/address."
    elif kind == "websocket":
        return None, None, "WebSocket endpoints are not supported by these lookups."
    elif kind == "url":
        if item.get("scheme") not in {"http", "https"}:
            return None, None, "Only explicit HTTP(S) URLs can be checked."
        # Refang only the authority, not the path. Use the extraction parser to
        # verify round-trip fidelity and ensure sensitive components were omitted.
        prefix, _, rest = value.partition("://")
        if prefix not in {"hxxp", "hxxps"}:
            return None, None, "Invalid URL candidate."
        authority, sep, path = rest.partition("/")
        target = (
            prefix.replace("hxxp", "http", 1)
            + "://"
            + refang_host(authority)
            + sep
            + path
        )
        try:
            parsed = urlsplit(target)
            candidates = parse_url(target)
            if (
                parsed.username is None
                and parsed.password is None
                and not parsed.query
                and not parsed.fragment
                and public_host(parsed.hostname or "")
                and candidates
                and candidates[0][0]["value"] == value
                and not candidates[0][0]["redacted"]
            ):
                return "url", target, None
        except (ValueError, UnicodeError):
            pass
        return None, None, "URL is incomplete, sensitive or has a non-public host."
    return None, None, "Unsupported or malformed indicator."


def create_snapshot(hostname, ioc, scripts=()):
    if ioc is None and not scripts:
        return None
    # Also allow checks of actual collected script content hashes, not just
    # hash-like literals within their source. Never include incomplete bodies.
    items = {
        (item["type"], item["value"]): {**item, "origin": "extracted", "hash_bases": []}
        for item in (ioc or {}).get("indicators", [])
    }
    for script in scripts:
        digest, basis = script.get("sha256"), script.get("hash_basis")
        if (
            script.get("status") != "collected"
            or not isinstance(digest, str)
            or not re.fullmatch(r"[a-f0-9]{64}", digest)
            or basis not in {"response_bytes", "inline_utf8"}
        ):
            continue
        key = ("sha256", digest)
        item = items.setdefault(
            key,
            {
                "type": "sha256",
                "value": digest,
                "redacted": False,
                "origin": "collected_script",
                "hash_bases": [],
            },
        )
        if item["origin"] == "extracted":
            item["origin"] = "both"
        if basis not in item["hash_bases"]:
            item["hash_bases"].append(basis)
    candidates, allowed = [], {}
    for item in items.values():
        lookup_kind, target, reason = eligible_target(item)
        indicator_id = hashlib.sha256(
            (item["type"] + "\0" + item["value"]).encode("utf-8")
        ).hexdigest()
        entry = {
            "indicator_id": indicator_id,
            "type": item["type"],
            "value": item["value"],
            "providers": PROVIDERS.get(lookup_kind, []),
            "reason": reason,
            "origin": item["origin"],
            "hash_bases": item["hash_bases"],
        }
        candidates.append(entry)
        if lookup_kind:
            allowed[indicator_id] = {
                **entry,
                "lookup_kind": lookup_kind,
                "target": target,
            }
    snapshot_id = uuid.uuid4().hex if allowed else None
    if snapshot_id:
        _snapshots.get_or_fetch(
            snapshot_id, lambda: {"hostname": hostname, "allowed": allowed}
        )
    return {
        "snapshot_id": snapshot_id,
        "candidates": candidates,
        "expires_in_seconds": SNAPSHOT_TTL,
    }


def get_snapshot(snapshot_id):
    return _snapshots.get_if_present(snapshot_id)


def date_value(value):
    try:
        if type(value) is int and value > 0:
            return datetime.fromtimestamp(value, timezone.utc)
        if isinstance(value, str) and len(value) <= 64:
            stamp = datetime.fromisoformat(value.replace("Z", "+00:00"))
            return (
                stamp.replace(tzinfo=timezone.utc)
                if stamp.tzinfo is None
                else stamp.astimezone(timezone.utc)
            )
    except (ValueError, OverflowError, OSError):
        pass
    return None


def compact_report(provider, report):
    """Expose fixed numeric evidence and provider event time, not raw payloads."""
    metrics = {}

    def add(key, value, maximum=2**53 - 1):
        if type(value) is int and 0 <= value <= maximum:
            metrics[key] = value

    event, label = None, None
    if provider == "VirusTotal":
        stats = report.get("stats") or {}
        for key in (
            "malicious",
            "suspicious",
            "harmless",
            "undetected",
            "timeout",
            "confirmed-timeout",
            "failure",
            "type-unsupported",
        ):
            add(key, stats.get(key))
        add("total_engines", report.get("total_engines"))
        event, label = date_value(report.get("last_analysis_date")), "Last analysis"
    elif provider == "AbuseIPDB":
        add("abuse_confidence_score", report.get("abuse_confidence_score"), 100)
        add("total_reports", report.get("total_reports"))
        add("distinct_reporters", report.get("distinct_reporters"))
        event, label = date_value(report.get("last_reported_at")), "Last report"
    elif provider == "URLhaus":
        for key in ("url_count", "returned_count", "online_count", "offline_count"):
            add(key, report.get(key))
        dates = [date_value(row.get("date_added")) for row in report.get("urls", [])]
        event = max((stamp for stamp in dates if stamp is not None), default=None)
        label = "Latest listed URL added"
    elif provider == "ThreatFox":
        add("returned_count", report.get("returned_count"))
        levels = [row.get("confidence_level") for row in report.get("iocs", [])]
        valid = [level for level in levels if type(level) is int and 0 <= level <= 100]
        if valid:
            add("max_ioc_confidence", max(valid), 100)
        dates = [
            date_value(row.get("last_seen")) or date_value(row.get("first_seen"))
            for row in report.get("iocs", [])
        ]
        event = max((stamp for stamp in dates if stamp is not None), default=None)
        label = "Latest listed IOC seen"
    return metrics, event, label if event else None


def lookup(snapshot_id, entry, provider, refresh=False):
    kind, target = entry["lookup_kind"], entry["target"]
    if provider not in entry["providers"]:
        raise ValueError("Provider is not supported for this indicator")
    if provider == "VirusTotal":
        report = get_virustotal_reputation(target, kind, refresh=refresh)
    elif provider == "ThreatFox":
        report = get_threatfox_reputation(target, kind, refresh=refresh)
    elif provider == "URLhaus":
        report = get_urlhaus_reputation(target, refresh=refresh)
    else:
        report = get_abuseipdb_reputation(target, refresh=refresh)

    status, _ = reputation_outcome(report)
    metrics, event, label = (
        compact_report(provider, report)
        if status in {APIStatus.OK, APIStatus.PARTIAL, APIStatus.NO_DATA}
        else ({}, None, None)
    )
    if status == APIStatus.OK and not metrics:
        status = APIStatus.PARTIAL
    # Avoid returning arbitrary provider messages or related raw URLs.
    message = None
    if status == APIStatus.UNAVAILABLE and failure_code(report) == "NOT_CONFIGURED":
        message = f"{provider} API key not configured."
    elif status == APIStatus.BLOCKED:
        message = f"{provider} rejected or refused the lookup."
    data = {
        "snapshot_id": snapshot_id,
        "indicator_id": entry["indicator_id"],
        "type": entry["type"],
        "value": entry["value"],
        "provider": provider,
        "lookup_kind": kind,
        "metrics": metrics,
        "event_at": event,
        "event_label": label,
    }
    return response(
        entry["value"],
        provider,
        data,
        status,
        message=message,
        cached=report.get("cached"),
        checked_at=date_value(report.get("checked_at")),
    )
