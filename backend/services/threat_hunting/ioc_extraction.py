"""Bounded, offline indicator extraction from complete inert JavaScript bytes.

These are textual candidates, not verified IOCs. Do not resolve, contact,
execute, decode payloads, or return original source text.
"""

import ipaddress
import re
from bisect import bisect_right
from collections import Counter
from heapq import merge
from time import monotonic
from urllib.parse import urlsplit

from services.common.domains import DOMAIN_PATTERN
from services.common.investigation_scope import describe_scope
from services.common.network import classify_ip
from services.threat_hunting.local_network import classify_local_host

SCHEMA_VERSION = 1
MAX_SCRIPT_BYTES = 512 * 1024
MAX_INDICATORS_PER_SCRIPT = 80
MAX_REPORT_INDICATORS = 500
MAX_CANDIDATES = 4000
MAX_URL_CHARS = 2048
MAX_PATH_CHARS = 512
SCAN_SECONDS = 0.75
TYPES = ("domain", "ipv4", "ipv6", "url", "websocket", "md5", "sha1", "sha256")

_URL = re.compile(
    r"(?i)(?<![\w+.-])(?:(?:https?|wss?):(?:/|\\/){2}|(?<=['\"\x60])(?:/|\\/){2})(?:\\/|[^\s'\"\x60\\<>])+"
)
_LITERAL = re.compile(r"(?P<q>['\"\x60])(?P<host>[a-zA-Z0-9.:[\]%-]{1,300})(?P=q)")
# Require an explicit algorithm label: arbitrary 32/40/64-character hex
# strings might be credentials or tokens, not hashes.
_HASH = re.compile(
    r"(?i)(?<![\w-])(?P<alg>md5|sha[-_]?1|sha[-_]?256)[\"']?\s{0,8}[:=]\s{0,8}(?P<quote>['\"\x60])?(?P<digest>[a-f0-9]{32,64})(?(quote)(?P=quote)|(?![\w.-]))"
)
_HASH_LENGTH = {"md5": 32, "sha1": 40, "sha256": 64}
_SAFE_PATH = re.compile(r"/[A-Za-z0-9._~/-]*")
_SECRET_SEGMENT = re.compile(
    r"(?i)(?:token|password|passwd|secret|api[-_]?key|session[-_]?id|credential|signature|access[-_]?key)(?:[-_].*)?"
)
_TOKEN_SEGMENT = re.compile(
    r"(?i)(?:[a-f0-9]{24,}|[a-z0-9_-]{33,}|[a-z0-9_-]{12,}\.[a-z0-9_-]{12,}\.[a-z0-9_-]{12,})"
)
_SPECIAL_SUFFIXES = (".localhost", ".local", ".test", ".invalid", ".example", ".onion")


def host_identity(raw, *, literal=False):
    if not raw or len(raw) > 300:
        return None
    raw = raw.lower().rstrip(".")
    if "%" in raw:
        if ":" not in raw:
            return None
        raw = raw.split("%", 1)[0]
    try:
        address = ipaddress.ip_address(raw)
    except ValueError:
        if raw == "localhost" or raw.endswith(_SPECIAL_SUFFIXES):
            if raw != "localhost" and not DOMAIN_PATTERN.fullmatch(raw):
                return None
            scope = "local" if classify_local_host(raw) else "special_use"
            return "domain", raw, scope
        if not DOMAIN_PATTERN.fullmatch(raw):
            return None
        if literal:
            # Suppress common file extensions and unqualified property names.
            # The existing PSL extractor has network downloads disabled.
            try:
                describe_scope(raw)
            except ValueError:
                return None
        return "domain", raw, "unresolved"
    return (
        "ipv4" if address.version == 4 else "ipv6",
        str(address),
        "public" if classify_ip(str(address)) == "Public" else "non_public",
    )


def defang_host(value):
    return value.replace(".", "[.]").replace(":", "[:]")


def safe_path(path, credentials=False):
    """Retain ordinary paths; omit complex or token-like paths conservatively."""
    path = path or "/"
    if credentials or len(path) > MAX_PATH_CHARS or not _SAFE_PATH.fullmatch(path):
        return "/", True
    segments = [part for part in path.split("/") if part]
    if any(
        len(part) > 64
        or _SECRET_SEGMENT.fullmatch(part)
        or _TOKEN_SEGMENT.fullmatch(part)
        for part in segments
    ):
        return "/", True
    return path, False


def indicator(
    kind, value, scope=None, *, scheme=None, port=None, host=None, redacted=False
):
    return {
        "type": kind,
        "value": value,
        "address_scope": scope,
        "scheme": scheme,
        "port": port,
        "host": host,
        "redacted": redacted,
    }


def parse_url(value):
    if len(value) > MAX_URL_CHARS:
        return []
    try:
        parsed = urlsplit(value)
        if parsed.scheme not in {"http", "https", "ws", "wss", ""} or not parsed.netloc:
            return []
        identity = host_identity(parsed.hostname)
        if identity is None:
            return []
        kind, host, scope = identity
        port = parsed.port
        if port == 0:
            return []
    except (ValueError, UnicodeError):
        return []
    path, path_redacted = safe_path(
        parsed.path, parsed.username is not None or parsed.password is not None
    )
    # A redacted candidate is never asserted to be the exact original URL.
    redacted = (
        path_redacted
        or bool(parsed.query or parsed.fragment)
        or "?" in value
        or "#" in value
        or "%" in (parsed.hostname or "")
    )
    display_host = defang_host(host)
    authority = f"[{display_host}]" if kind == "ipv6" else display_host
    if port is not None:
        authority += f":{port}"
    prefixes = {
        "http": "hxxp://",
        "https": "hxxps://",
        "ws": "ws[:]//",
        "wss": "wss[:]//",
        "": "[//]",
    }
    display = prefixes[parsed.scheme] + authority + path
    endpoint_type = "websocket" if parsed.scheme in {"ws", "wss"} else "url"
    return [
        (
            indicator(
                endpoint_type,
                display,
                scope,
                scheme=parsed.scheme or None,
                port=port,
                host=display_host,
                redacted=redacted,
            ),
            "url_reference",
        ),
        (indicator(kind, display_host, scope), "url_host"),
    ]


def parse_literal(value):
    # First accept a bare IPv6 literal; then try a validated authority.
    identity = host_identity(
        value[1:-1] if value.startswith("[") and value.endswith("]") else value,
        literal=True,
    )
    if identity is None:
        try:
            parsed = urlsplit("//" + value)
            if (
                parsed.username is not None
                or parsed.password is not None
                or parsed.path
                or parsed.query
                or parsed.fragment
            ):
                return None
            if parsed.port == 0:
                return None
            identity = host_identity(parsed.hostname, literal=True)
        except (ValueError, UnicodeError):
            return None
    if identity is None:
        return None
    kind, host, scope = identity
    return indicator(kind, defang_host(host), scope)


def unavailable(reason):
    return {
        "status": "unavailable",
        "reason": reason,
        "indicators": [],
        "limited": False,
    }


def scan_iocs(body, *, deadline=None):
    """Extract only bounded literal candidates, tracking unknown coverage."""
    if len(body) > MAX_SCRIPT_BYTES:
        return unavailable("Script exceeds indicator extraction size limit")
    end = (
        min(monotonic() + SCAN_SECONDS, deadline)
        if deadline is not None
        else monotonic() + SCAN_SECONDS
    )
    if monotonic() >= end:
        return unavailable("Indicator extraction time budget reached")
    encoding = "utf-16" if body.startswith((b"\xff\xfe", b"\xfe\xff")) else "utf-8-sig"
    try:
        text = body.decode(encoding)
    except UnicodeError:
        return unavailable("Unsupported script text encoding")
    newlines = [match.start() for match in re.finditer("\n", text)]
    entries = {}
    limited = False
    candidates = merge(
        ((match.start(), "url", match) for match in _URL.finditer(text)),
        ((match.start(), "literal", match) for match in _LITERAL.finditer(text)),
        ((match.start(), "hash", match) for match in _HASH.finditer(text)),
        key=lambda entry: entry[0],
    )
    # Cache repeated bare literal normalization within this script.
    parsed_literals = {}
    for count, (offset, kind, match) in enumerate(candidates, 1):
        if count > MAX_CANDIDATES or monotonic() >= end:
            limited = True
            break
        if kind == "url":
            if len(match.group()) > MAX_URL_CHARS:
                limited = True
                continue
            found = parse_url(match.group().replace("\\/", "/"))
        elif kind == "literal":
            value = match.group("host")
            if value not in parsed_literals:
                parsed_literals[value] = parse_literal(value)
            parsed = parsed_literals[value]
            found = [(parsed, "quoted_host")] if parsed is not None else []
        else:
            alg = match.group("alg").lower().replace("-", "").replace("_", "")
            digest = match.group("digest").lower()
            found = (
                [(indicator(alg, digest), "hash_label")]
                if len(digest) == _HASH_LENGTH[alg]
                else []
            )
        for candidate, context in found:
            key = (candidate["type"], candidate["value"])
            if key not in entries:
                if len(entries) >= MAX_INDICATORS_PER_SCRIPT:
                    limited = True
                    continue
                entries[key] = {
                    **candidate,
                    "first_line": bisect_right(newlines, offset) + 1,
                    "occurrences": 0,
                    "contexts": [],
                }
            entry = entries[key]
            entry["occurrences"] += 1
            entry["redacted"] |= candidate["redacted"]
            if context not in entry["contexts"]:
                entry["contexts"].append(context)
    if monotonic() >= end:
        limited = True
    return {
        "status": "partial" if limited else "ok",
        "reason": "Indicator extraction time, candidate or evidence limit reached"
        if limited
        else None,
        "indicators": list(entries.values()),
        "limited": limited,
    }


def summarize_iocs(rows, inventory, collection_incomplete):
    """Group normalized candidates across unique script hashes, not URL aliases."""
    scans = {}
    for row in rows:
        digest = row.get("sha256")
        if row.get("ioc") is not None and digest and digest not in scans:
            scans[digest] = row["ioc"]
    indicators = {}
    limited = False
    for digest, scan in scans.items():
        for item in scan["indicators"]:
            key = (item["type"], item["value"])
            if key not in indicators:
                if len(indicators) >= MAX_REPORT_INDICATORS:
                    limited = True
                    continue
                indicators[key] = {
                    **{
                        name: item[name]
                        for name in (
                            "type",
                            "value",
                            "address_scope",
                            "scheme",
                            "port",
                            "host",
                            "redacted",
                        )
                    },
                    "occurrences": 0,
                    "script_count": 0,
                    "evidence": [],
                }
            entry = indicators[key]
            entry["redacted"] |= item["redacted"]
            entry["occurrences"] += item["occurrences"]
            entry["script_count"] += 1
            entry["evidence"].append(
                {
                    "sha256": digest,
                    "first_line": item["first_line"],
                    "occurrences": item["occurrences"],
                    "contexts": item["contexts"],
                    "scan_status": scan["status"],
                    "redacted": item["redacted"],
                }
            )
    analyzed = sum(scan["status"] in {"ok", "partial"} for scan in scans.values())
    partial = sum(scan["status"] == "partial" for scan in scans.values())
    failed = inventory["unique_contents"] - analyzed
    if not inventory["discovered"] and not collection_incomplete:
        status = "no_data"
    elif not analyzed:
        status = "unavailable"
    elif collection_incomplete or partial or failed or limited:
        status = "partial"
    else:
        status = "ok"
    entries = sorted(
        indicators.values(), key=lambda item: (TYPES.index(item["type"]), item["value"])
    )
    counts = Counter(item["type"] for item in entries)
    return {
        "schema_version": SCHEMA_VERSION,
        "status": status,
        "analyzed_scripts": analyzed,
        "partial_scripts": partial,
        "unavailable_scripts": failed,
        "scripts_with_indicators": sum(
            bool(scan["indicators"]) for scan in scans.values()
        ),
        "distinct_indicators": len(entries),
        "uncollected_references": inventory["not_collected"],
        "type_counts": {kind: counts[kind] for kind in TYPES},
        "limited": limited or any(scan["limited"] for scan in scans.values()),
        "indicators": entries,
    }
