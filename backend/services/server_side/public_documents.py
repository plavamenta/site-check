"""Small, same-host HTTPS observations of standard public web documents."""
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
import http.client
import re
from urllib.parse import urljoin, urlsplit, urlunsplit
import xml.etree.ElementTree as ET

from services.server_side.http_client import (
    validate_destination, resolve_public_addresses, PublicHTTPSConnection
)
from services.server_side.document_connection import connect_document
from services.server_side.cache import get_cached_result, set_cached_result

MAX_BYTES = 256 * 1024
MAX_REDIRECTS = 5
SAMPLE_SIZE = 10
REDIRECTS = {301, 302, 303, 307, 308}


def visible_reference(value):
    """Display a bounded reference without credentials, query values or fragments."""
    value = value.strip()
    if len(value) > 2048 or any(ord(c) < 32 for c in value):
        return None
    try:
        p = urlsplit(value)
        if p.username is not None or p.password is not None:
            return None
        if p.scheme and p.scheme not in {"http", "https", "mailto", "tel"}:
            return None
        return urlunsplit((p.scheme, p.netloc, p.path,
                           "REDACTED" if p.query else "", ""))[:512]
    except ValueError:
        return None


def fetch_document(hostname, path):
    url = f"https://{hostname}{path}"
    visited = set()
    chain = []
    for index in range(MAX_REDIRECTS + 1):
        conn = None
        try:
            parsed, port = validate_destination(url)
            if (parsed.scheme != "https" or parsed.hostname != hostname
                    or port != 443 or parsed.query or parsed.fragment):
                raise ValueError("Outside document scope")
            if url in visited:
                raise ValueError("Redirect loop")
            visited.add(url)
            addresses = resolve_public_addresses(hostname, port)
            conn = connect_document(PublicHTTPSConnection, hostname, addresses, port)
            conn.request("GET", parsed.path or "/", headers={
                "User-Agent": "SiteCheck/1.0",
                "Accept": "text/plain, application/xml, text/xml",
                "Accept-Encoding": "identity",
                "Connection": "close"
            })
            response = conn.getresponse()
            status = response.status
            chain.append({"url": visible_reference(url), "http_status": status})
            if response.getheader("cf-mitigated", "").lower() == "challenge":
                return {"status": "unavailable", "reason": "Challenge response", "chain": chain}
            if status in REDIRECTS:
                locations = [v for k, v in response.getheaders() if k.lower() == "location"]
                if len(locations) != 1 or not locations[0] or index == MAX_REDIRECTS:
                    raise ValueError("Missing/ambiguous Location or redirect limit")
                url = urljoin(url, locations[0])
                continue
            if status in {404, 410}:
                return {"status": "missing", "chain": chain}
            if status != 200:
                return {"status": "unavailable", "reason": f"HTTP {status}", "chain": chain}
            if response.getheader("Content-Encoding", "identity").lower() != "identity":
                return {"status": "unavailable", "reason": "Unsupported content encoding", "chain": chain}
            body = response.read(MAX_BYTES + 1)
            if len(body) > MAX_BYTES:
                return {"status": "unavailable", "reason": "Document exceeds 256 KiB limit", "chain": chain}
            return {"status": "received", "chain": chain, "body": body,
                    "content_type": response.getheader("Content-Type", "").split(";")[0].strip().lower()}
        except (OSError, ValueError, http.client.HTTPException, UnicodeError):
            return {"status": "unavailable", "reason": "Connection, TLS, or redirect scope check failed", "chain": chain}
        finally:
            if conn:
                conn.close()
    return {"status": "unavailable", "reason": "Redirect limit", "chain": chain}


def parse_security(body):
    fields = {}
    for line in body.decode("utf-8-sig").splitlines():
        key, sep, val = line.partition(":")
        key = key.strip().lower()
        if sep and key in {"contact", "expires", "policy", "canonical", "preferred-languages"}:
            value = visible_reference(val)
            if value:
                fields.setdefault(key, []).append(value)
    if not fields.get("contact") and not fields.get("expires"):
        return None
    expires = fields.get("expires", [])
    expiry = "missing" if not expires else "invalid"
    if len(expires) == 1:
        try:
            date = datetime.fromisoformat(expires[0].replace("Z", "+00:00"))
            if date.tzinfo is not None:
                expiry = "expired" if date <= datetime.now(timezone.utc) else "current"
        except ValueError:
            pass
    return {"contacts": fields.get("contact", [])[:SAMPLE_SIZE],
            "expires": expires[:1], "expiry_status": expiry,
            "policy": fields.get("policy", [])[:SAMPLE_SIZE],
            "canonical": fields.get("canonical", [])[:SAMPLE_SIZE],
            "preferred_languages": fields.get("preferred-languages", [])[:SAMPLE_SIZE]}


def parse_robots(body):
    counts = {"user-agent": 0, "allow": 0, "disallow": 0, "sitemap": 0}
    samples = {}
    recognized = False
    for line in body.decode("utf-8-sig").splitlines():
        key, sep, val = line.split("#", 1)[0].partition(":")
        key = key.strip().lower()
        if not sep or key not in counts:
            continue
        recognized = True
        if not val.strip():
            continue
        counts[key] += 1
        visible = visible_reference(val)
        items = samples.setdefault(key, [])
        if visible and len(items) < SAMPLE_SIZE:
            items.append(visible)
    if not recognized and body.strip() and any(
            line.strip() and not line.lstrip().startswith(b"#") for line in body.splitlines()):
        return None
    return {"counts": counts, "samples": samples}


def parse_sitemap(body):
    # Reject DTD/entity declarations before parsing; accept UTF-8 only.
    xml = body.decode("utf-8-sig")
    if re.search(r"<!\s*(?:DOCTYPE|ENTITY)", xml, re.IGNORECASE):
        return None
    root = ET.fromstring(xml)
    ns = "{http://www.sitemaps.org/schemas/sitemap/0.9}"
    if root.tag in {ns + "urlset", "urlset"}:
        kind, child = "urlset", "url"
    elif root.tag in {ns + "sitemapindex", "sitemapindex"}:
        kind, child = "sitemapindex", "sitemap"
    else:
        return None
    prefix = ns if root.tag.startswith(ns) else ""
    entries = root.findall(prefix + child)
    locations = []
    for entry in entries:
        loc = entry.find(prefix + "loc")
        if loc is not None and loc.text:
            locations.append(loc.text)
    samples = []
    for loc in locations[:SAMPLE_SIZE]:
        value = visible_reference(loc)
        if value:
            samples.append(value)
    return {"kind": kind, "entry_count": len(entries), "location_count": len(locations),
            "locations": samples}


def inspect_document(hostname, kind):
    paths = {"security.txt": "/.well-known/security.txt", "robots.txt": "/robots.txt",
             "sitemap.xml": "/sitemap.xml"}
    path = paths[kind]
    report = fetch_document(hostname, path)
    if kind == "security.txt" and report["status"] == "missing":
        first_chain = report["chain"]
        path = "/security.txt"
        report = fetch_document(hostname, path)
        report["chain"] = first_chain + report["chain"]
    result = {"document": kind, "path": path, **report}
    if result["status"] != "received":
        return result
    body = result.pop("body")
    content_type = result["content_type"]
    parser = {"security.txt": parse_security, "robots.txt": parse_robots,
              "sitemap.xml": parse_sitemap}[kind]
    try:
        if content_type in {"text/html", "application/xhtml+xml"} or body.lstrip().lower().startswith(b"<!doctype html"):
            details = None
        else:
            details = parser(body)
    except (ValueError, UnicodeError, ET.ParseError):
        details = None
    result.update(status="present" if details is not None else "unrecognized",
                  details=details)
    if details is None:
        result["reason"] = "HTTP 200 response did not contain a recognized document"
    return result


def get_public_documents(domain, refresh=False):
    domain = domain.lower().rstrip(".")
    key = ("public-documents-v1", domain)
    if not refresh:
        cached = get_cached_result(key)
        if cached is not None:
            return {**cached, "cached": True}
    kinds = ("security.txt", "robots.txt", "sitemap.xml")
    with ThreadPoolExecutor(max_workers=3) as executor:
        documents = list(executor.map(lambda kind: inspect_document(domain, kind), kinds))
    report = {"domain": domain, "checked_at": datetime.now(timezone.utc).isoformat(),
              "documents": documents, "cached": False,
              "status": "ok" if all(doc["status"] in {"present", "missing"} for doc in documents) else "partial"}
    if report["status"] == "ok":
        set_cached_result(key, report)
    return report
