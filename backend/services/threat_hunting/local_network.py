"""Scan inert script bytes for literal local-network references.

This is not JavaScript execution, data-flow analysis, DNS resolution, or a
network probe. Return only normalized host/port evidence, not source strings,
URL paths, queries, credentials, or clickable URLs.
"""

import ipaddress
import re
from bisect import bisect_right
from urllib.parse import urlsplit

MAX_FINDINGS_PER_SCRIPT = 25
MAX_URL_CHARS = 4096

# Explicit HTTP(S)/WS(S) URLs and quoted protocol-relative URL references.
_URL = re.compile(
    r"(?i)(?<![\w+.-])(?:(?:https?|wss?)://|(?<=['\"\x60])//)[^\s'\"\x60\\<>]+"
)
# A quoted host (optionally with port) or IP literal. Not embedded IP-looking
# substrings inside arbitrary identifiers, public URLs, or paths.
_LITERAL = re.compile(r"(?P<q>['\"\x60])(?P<host>[a-zA-Z0-9.:[\]%-]{1,300})(?P=q)")
_LOCAL_NAME = re.compile(
    r"(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)*(?:localhost|local)"
)
_PRIVATE_V4 = tuple(
    ipaddress.ip_network(net)
    for net in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")
)
_SHARED_V4 = ipaddress.ip_network("100.64.0.0/10")
_ULA = ipaddress.ip_network("fc00::/7")


def classify_local_host(host):
    """Return normalized host/category only for explicit local destinations."""
    if not host:
        return None
    text = host.lower().rstrip(".")
    if "%" in text and ":" not in text:
        return None
    try:
        # Scope/zone identifiers are not exported.
        ip = ipaddress.ip_address(text.split("%", 1)[0])
    except ValueError:
        if (
            len(text) <= 253
            and _LOCAL_NAME.fullmatch(text)
            and (text == "localhost" or text.endswith((".localhost", ".local")))
        ):
            return text, "local_hostname"
        return None

    actual = (
        ip.ipv4_mapped
        if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None
        else ip
    )
    if actual.is_loopback:
        category = "loopback"
    elif actual.is_link_local:
        category = "link_local"
    elif actual.is_unspecified:
        category = "unspecified"
    elif isinstance(actual, ipaddress.IPv4Address):
        if any(actual in net for net in _PRIVATE_V4):
            category = "private_ipv4"
        elif actual in _SHARED_V4:
            category = "shared_ipv4"
        else:
            return None
    elif actual in _ULA:
        category = "private_ipv6"
    else:
        return None
    return str(ip), category


def parse_destination(value, *, literal=False):
    """Parse only the authority of an explicit URL or standalone host."""
    if literal:
        # Bare IPv6 literals are valid host evidence but not URLs.
        try:
            ip = ipaddress.ip_address(value.split("%", 1)[0] if ":" in value else value)
        except ValueError:
            pass
        else:
            identified = classify_local_host(str(ip))
            return (*identified, None, None) if identified else None
    try:
        parsed = urlsplit("//" + value if literal else value)
        if literal and (
            parsed.username is not None
            or parsed.password is not None
            or parsed.path
            or parsed.query
            or parsed.fragment
        ):
            return None
        identified = classify_local_host(parsed.hostname)
        port = parsed.port
    except ValueError:
        return None
    return (*identified, parsed.scheme or None, port) if identified else None


def scan_local_network(body):
    """Return bounded literal evidence and a flag for incomplete scans."""
    limited = False
    encoding = "utf-16" if body.startswith((b"\xff\xfe", b"\xfe\xff")) else "utf-8-sig"
    try:
        text = body.decode(encoding)
    except UnicodeError:
        text = body.decode(encoding, errors="replace")
        limited = True
    newlines = [match.start() for match in re.finditer("\n", text)]
    findings = {}

    # Source-order iteration for reproducible first-line evidence without a
    # list of every match in a large/minified script.
    from heapq import merge

    candidates = merge(
        ((m.start(), m.group(), "url") for m in _URL.finditer(text)),
        ((m.start(), m.group("host"), "literal") for m in _LITERAL.finditer(text)),
        key=lambda item: item[0],
    )
    for offset, value, kind in candidates:
        if len(value) > MAX_URL_CHARS:
            limited = True
            continue
        destination = parse_destination(value, literal=kind == "literal")
        if destination is None:
            continue
        host, category, scheme, port = destination
        key = (host, scheme, port, kind)
        if key not in findings:
            if len(findings) >= MAX_FINDINGS_PER_SCRIPT:
                limited = True
                continue
            findings[key] = {
                "host": host,
                "category": category,
                "scheme": scheme,
                "port": port,
                "kind": kind,
                "first_line": bisect_right(newlines, offset) + 1,
                "occurrences": 0,
            }
        findings[key]["occurrences"] += 1
    return {"references": list(findings.values()), "limited": limited}


def summarize_local_network(rows, inventory_report):
    """Track coverage separately from positive observations."""
    scans = [row for row in rows if row.get("local_network") is not None]
    analyzed = {row["sha256"] for row in scans}
    positive = {row["sha256"] for row in scans if row["local_network"]["references"]}
    hosts = {ref["host"] for row in scans for ref in row["local_network"]["references"]}
    limited = any(row["local_network"]["limited"] for row in scans)
    incomplete = inventory_report["status"] == "partial" or limited
    return {
        "status": "partial" if incomplete else "ok" if hosts else "no_data",
        "analyzed_scripts": len(analyzed),
        "scripts_with_references": len(positive),
        "distinct_hosts": len(hosts),
        "reference_rows": sum(len(row["local_network"]["references"]) for row in scans),
        "limited": limited,
    }
