"""On-demand, bounded resource collection for client-side integrity & monitoring.

Uses the same pinned connections, redirect scope, robots and download budgets
as Script Threat Hunting, but does not run its expensive analysis pipeline.
Only digests, redacted references and fixed evidence leave the worker.
"""

import hashlib
import http.client
import ssl
import subprocess
import sys
from pathlib import Path
from threading import BoundedSemaphore
from urllib.parse import urlsplit

from bs4 import BeautifulSoup

from services.client_side import advisory_lookup
from services.client_side.document_client import normalize_target
from services.client_side.html_analysis import (
    display_reference,
    origin_key,
    parse_http_url,
)
from services.client_side.page_analysis import HTML_MEDIA_TYPES, validate_page_target
from services.client_side.resource_integrity import (
    byte_digests,
    service_worker_references,
    verify_integrity,
)
from services.common import process_runner
from services.common.api_result import utc_now
from services.common.document_fetch import HTML_LIMIT, ContentUnavailable
from services.common.network import DestinationBlocked
from services.common.ttl_cache import TTLCache
from services.common.worker_limits import limit_memory
from services.threat_hunting.script_inventory import (
    MAX_DOWNLOADS,
    MAX_ROWS,
    Collector,
    script_type,
)

SOURCE = "Static resource intelligence"
RESULT_PREFIX = "SITECHECK_RESOURCE_RESULT:"
WORKERS = BoundedSemaphore(2)
WORKER_TIMEOUT = 50
CACHE = TTLCache(
    ttl=600,
    max_entries=64,
    cacheable=lambda r: r["status"] in {"ok", "partial", "no_data"},
)
MAX_EXTRA = 8
MAX_INLINE = 12
MAX_SW = 100
MEDIA = {
    "stylesheet": ("text/css",),
    "image": (
        "image/png",
        "image/jpeg",
        "image/gif",
        "image/webp",
        "image/svg+xml",
        "image/x-icon",
        "image/vnd.microsoft.icon",
        "image/avif",
    ),
}


def reference_id(parsed):
    # Never hash a rejected raw URL (which may contain sensitive parameters).
    if parsed is None:
        return None
    try:
        canonical = normalize_target(parsed.hostname, parsed.geturl())
        return hashlib.sha256(canonical.encode("ascii")).hexdigest()
    except (ContentUnavailable, DestinationBlocked, ValueError, UnicodeError):
        return None


def new_report(hostname, target, include):
    return {
        "hostname": hostname,
        "target_url": target,
        "page_url": None,
        "page_id": None,
        "checked_at": utc_now(),
        "status": "unavailable",
        "http_status": None,
        "include_third_party": include,
        "scripts": [],
        "external_resources": [],
        "dependencies": [],
        "service_workers": [],
        "service_worker_status": "unavailable",
        "inventory_complete": False,
        "summary": None,
        "warnings": [],
        "error": None,
    }


class ResourceCollector(Collector):
    def body_metadata(self, body):
        return {
            "sha256": hashlib.sha256(body).hexdigest(),
            "size_bytes": len(body),
            "digests": byte_digests(body),
            "service_workers": service_worker_references(
                body, self.base_url, deadline=self.deadline
            ),
        }

    def probe(self, parsed, page_origin, kind):
        """Fetch a bounded first byte only; status is evidence, not ownership/takeover."""
        if not self.include_third_party:
            return {
                "status": "skipped",
                "reason": "Cross-origin collection not enabled",
            }
        if page_origin[0] == "https" and parsed.scheme == "http":
            return {"status": "blocked", "reason": "Unencrypted resource on HTTPS page"}
        if self.downloads >= MAX_DOWNLOADS:
            return {"status": "skipped", "reason": "Collection limit reached"}
        try:
            url = normalize_target(parsed.hostname, parsed.geturl())
        except (DestinationBlocked, ContentUnavailable, ValueError):
            return {
                "status": "blocked",
                "reason": "Reference rejected by destination policy",
            }
        self.downloads += 1
        try:
            final, status, body, _ = self.fetch(
                parsed.hostname, url, 1, MEDIA[kind], allowed_origin=origin_key(parsed)
            )
            return {
                "status": "observed"
                if status == 200 and body is not None
                else "missing"
                if status in (404, 410)
                else "blocked"
                if status in (401, 403, 407, 451)
                else "unavailable",
                "http_status": status,
                "final_url": display_reference(urlsplit(final)),
                "reason": None if status == 200 else f"HTTP {status}",
            }
        except (
            DestinationBlocked,
            ContentUnavailable,
            ssl.SSLError,
            OSError,
            http.client.HTTPException,
            ValueError,
        ):
            return {
                "status": "unavailable",
                "reason": "Resource could not be assessed under collection policy",
            }

    def inspect(self, body, page_url, report, html_truncated=False):
        soup = BeautifulSoup(body, "html.parser")
        page_origin = origin_key(urlsplit(page_url))
        base = soup.find("base", href=True)
        parsed_base = parse_http_url(base.get("href"), page_url) if base else None
        self.base_url = parsed_base.geturl() if parsed_base else page_url
        scripts, workers, hints, external = [], [], {}, []
        complete = not html_truncated
        sw_partial = html_truncated
        inline_count = 0
        scanned = 0
        for index, tag in enumerate(soup.find_all("script"), 1):
            kind = script_type(tag.get("type"))
            if kind is None:
                continue
            if not tag.has_attr("src"):
                inline_count += 1
                if inline_count > MAX_INLINE or html_truncated:
                    sw_partial = True
                    continue
                result = service_worker_references(
                    tag.get_text().encode("utf-8"),
                    self.base_url,
                    deadline=self.deadline,
                )
                scanned += 1
                sw_partial |= result["status"] != "ok"
                workers.extend(
                    {"script": f"Inline script #{index}", **ref}
                    for ref in result["references"]
                )
                continue
            if len(scripts) >= MAX_ROWS:
                complete = False
                sw_partial = True
                continue
            parsed = parse_http_url(tag.get("src"), self.base_url)
            identity = reference_id(parsed)
            if identity is None:
                complete = False
            row = {
                "index": index,
                "reference_id": identity,
                "script_type": kind,
                "url": display_reference(parsed) if parsed else None,
                "scope": "same_origin"
                if parsed and origin_key(parsed) == page_origin
                else "cross_origin"
                if parsed
                else "unknown",
            }
            if parsed:
                hint = advisory_lookup.dependency_hint(parsed)
                if hint:
                    hints[(hint["package"], hint["version"])] = hint
            if not parsed or not identity:
                result = {
                    "status": "blocked",
                    "reason": "Unsupported or rejected reference",
                }
            else:
                result = self.external(parsed, page_origin)
            row.update(
                {
                    key: result.get(key)
                    for key in (
                        "status",
                        "reason",
                        "sha256",
                        "size_bytes",
                        "http_status",
                        "final_url",
                    )
                }
            )
            row["integrity"] = verify_integrity(
                tag.get("integrity") if tag.has_attr("integrity") else None,
                result.get("digests"),
            )
            scripts.append(row)
            if result.get("status") != "collected":
                sw_partial = True
                continue
            if identity not in self.worker_sources:
                self.worker_sources.add(identity)
                scanned += 1
                sw = result.get("service_workers", {})
                sw_partial |= sw.get("status") != "ok"
                workers.extend(
                    {"script": row["url"], **ref} for ref in sw.get("references", [])
                )
        # Only static external stylesheet and image references. Do not follow links,
        # forms, media embeds, worker URLs or arbitrary JS-generated destinations.
        seen = set()
        for tag in soup.find_all(["img", "link"]):
            kind = (
                "image"
                if tag.name == "img"
                else "stylesheet"
                if "stylesheet" in (tag.get("rel") or [])
                else None
            )
            if not kind:
                continue
            parsed = parse_http_url(
                tag.get("src" if kind == "image" else "href"), self.base_url
            )
            if not parsed or origin_key(parsed) == page_origin:
                continue
            identity = reference_id(parsed)
            if not identity or (kind, identity) in seen:
                continue
            seen.add((kind, identity))
            if len(external) >= MAX_EXTRA:
                report["warnings"].append("External stylesheet/image sample capped.")
                break
            external.append(
                {
                    "kind": kind,
                    "url": display_reference(parsed),
                    **self.probe(parsed, page_origin, kind),
                }
            )
        if len(workers) > MAX_SW:
            sw_partial = True
        integrity = [row["integrity"]["status"] for row in scripts]
        report.update(
            scripts=scripts,
            external_resources=external,
            dependencies=list(hints.values())[:MAX_ROWS],
            service_workers=workers[:MAX_SW],
            inventory_complete=complete,
            service_worker_status="partial" if sw_partial else "ok",
            summary={
                "script_references": len(scripts),
                "collected": sum(r["status"] == "collected" for r in scripts),
                "sri_matches": integrity.count("match"),
                "sri_mismatches": integrity.count("mismatch"),
                "sri_unverified": sum(
                    s in ("not_checked", "unavailable", "invalid_or_unsupported")
                    for s in integrity
                ),
                "missing_external": sum(
                    r.get("http_status") in (404, 410)
                    for r in scripts
                    if r["scope"] == "cross_origin"
                )
                + sum(r.get("http_status") in (404, 410) for r in external),
                "worker_sources_scanned": scanned,
            },
        )
        if not complete:
            report["warnings"].append(
                "Script reference inventory incomplete; removed references cannot be established."
            )
        if any(r["status"] != "collected" for r in scripts):
            report["warnings"].append(
                "Some script bytes unavailable or outside collection scope; integrity and changes are unverified."
            )
        if sw_partial:
            report["warnings"].append(
                "Service worker reference coverage is incomplete."
            )
        if external and any(
            r["status"] not in ("observed", "missing") for r in external
        ):
            report["warnings"].append(
                "Some external stylesheet/image references were not assessed."
            )
        report["status"] = (
            "partial"
            if report["warnings"]
            else "ok"
            if scripts or external or workers
            else "no_data"
        )
        return report

    def __init__(self, include):
        super().__init__(include)
        self.worker_sources = set()


def collect_page(hostname, target, include):
    report = new_report(hostname, target, include)
    collector = ResourceCollector(include)
    try:
        final, status, body, truncated = collector.fetch(
            hostname, target, HTML_LIMIT, HTML_MEDIA_TYPES
        )
        report["http_status"] = status
        if status != 200 or body is None:
            report["status"] = (
                "blocked"
                if status in (401, 403, 407, 451)
                else "rate_limited"
                if status == 429
                else "unavailable"
            )
            report["error"] = f"Page unavailable (HTTP {status})"
            return report
        report["page_url"] = display_reference(urlsplit(final))
        report["page_id"] = reference_id(urlsplit(final))
        return collector.inspect(body, final, report, truncated)
    except DestinationBlocked:
        report.update(
            status="blocked",
            error="Destination blocked by public IP or redirect policy",
        )
    except ssl.SSLError:
        report["error"] = "TLS verification failed"
    except ContentUnavailable as exc:
        report.update(status=exc.status.value, error=str(exc))
    except (OSError, http.client.HTTPException, ValueError):
        report["error"] = "Unable to inspect selected page"
    return report


def run_worker(hostname, target, include):
    report = new_report(hostname, target, include)
    if not WORKERS.acquire(blocking=False):
        return {**report, "error": "Resource analysis is busy"}
    try:
        proc = process_runner.run_process(
            [
                sys.executable,
                "-m",
                "services.client_side.resource_analysis",
                hostname,
                target,
                "1" if include else "0",
            ],
            cwd=Path(__file__).resolve().parents[2],
            timeout=WORKER_TIMEOUT,
        )
        result = process_runner.worker_result(proc, RESULT_PREFIX)
        if (
            result is not None
            and result.get("target_url") == target
            and result.get("hostname") == hostname
            and result.get("include_third_party") == include
            and isinstance(result.get("scripts"), list)
            and result.get("status")
            in {
                "ok",
                "partial",
                "no_data",
                "blocked",
                "unavailable",
                "rate_limited",
                "error",
            }
        ):
            return result
        report["error"] = "Resource analysis worker failed"
    except subprocess.TimeoutExpired:
        report["error"] = "Resource analysis timed out"
    except (OSError, ValueError):
        report["error"] = "Unable to run resource analysis"
    finally:
        WORKERS.release()
    return report


def get_resource_analysis(
    hostname,
    path="/",
    scheme="https",
    include_third_party=False,
    lookup_advisories=False,
    refresh=False,
):
    target = validate_page_target(hostname, path, scheme)
    report = CACHE.get_or_fetch(
        (target, include_third_party),
        lambda: run_worker(hostname, target, include_third_party),
        refresh=refresh,
    )
    advisories = {"source": "OSV", "status": "not_checked", "results": []}
    if lookup_advisories and report["status"] in {"ok", "partial", "no_data"}:
        advisories = advisory_lookup.lookup(report["dependencies"], refresh=refresh)
        if advisories["status"] in {"unavailable", "rate_limited", "partial"}:
            report = {
                **report,
                "status": "partial",
                "warnings": [
                    *report["warnings"],
                    "Dependency advisory lookup was incomplete.",
                ],
            }
    return {**report, "advisories": advisories}


if __name__ == "__main__":
    limit_memory()
    if len(sys.argv) != 4:
        sys.exit(2)
    host, target, include = sys.argv[1:]
    parsed = urlsplit(target)
    if (
        include not in {"0", "1"}
        or validate_page_target(host, parsed.path or "/", parsed.scheme) != target
    ):
        sys.exit(2)
    print(
        RESULT_PREFIX
        + process_runner.encode_worker_result(
            collect_page(host, target, include == "1")
        )
    )
