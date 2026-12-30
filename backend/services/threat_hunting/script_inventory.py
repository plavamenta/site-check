"""Bounded static script collection. Never execute, import, or serve script bytes."""

import hashlib
import http.client
import ssl
import subprocess
import sys
from pathlib import Path
from threading import BoundedSemaphore
from time import monotonic
from urllib.parse import urlsplit

from schemas.api import APIStatus
from services.client_side.document_client import (
    fetch_document,
    load_robots_policy,
    normalize_target,
    redirect_target,
)
from services.client_side.html_analysis import (
    display_reference,
    origin_key,
    parse_http_url,
)
from services.client_side.page_analysis import HTML_MEDIA_TYPES, validate_page_target
from services.common import process_runner
from services.common.api_result import utc_now
from services.common.deadline import deadline_scope
from services.common.document_fetch import (
    HTML_LIMIT,
    ContentUnavailable,
    check_robots,
)
from services.common.network import DestinationBlocked
from services.common.redirects import (
    MAX_REDIRECTS,
    REDIRECT_CODES,
    RedirectLimit,
    RedirectLoop,
    RedirectTrail,
)
from services.common.ttl_cache import TTLCache
from services.common.worker_limits import limit_memory
from services.threat_hunting.ast_analysis import scan_ast, summarize_ast
from services.threat_hunting.ioc_extraction import scan_iocs, summarize_iocs
from services.threat_hunting.local_network import (
    scan_local_network,
    summarize_local_network,
)
from services.threat_hunting.obfuscation import summarize_obfuscation
from services.threat_hunting.obfuscation import unavailable as obfuscation_unavailable
from services.threat_hunting.threat_findings import summarize_threat_findings
from services.threat_hunting.yara_detection import (
    rule_bundle_cache_key,
    scan_yara,
    summarize_yara,
)

SOURCE = "Static JavaScript inventory"
SCRIPT_MEDIA_TYPES = (
    "application/javascript",
    "text/javascript",
    "application/ecmascript",
    "text/ecmascript",
    "application/x-javascript",
    "text/x-javascript",
)
MAX_ROWS = 100
MAX_DOWNLOADS = 20
SCRIPT_LIMIT = 512 * 1024
TOTAL_LIMIT = 4 * 1024 * 1024
SOFT_TIMEOUT = 35
WORKER_TIMEOUT = 50
CACHE_TTL = 10 * 60
WORKERS = BoundedSemaphore(2)
RESULT_PREFIX = "SITECHECK_SCRIPT_RESULT:"
CACHE = TTLCache(
    ttl=CACHE_TTL,
    max_entries=64,
    cacheable=lambda result: result["status"] in {"ok", "no_data"},
)


def new_report(hostname, target, third_party):
    return {
        "hostname": hostname,
        "target_url": target,
        "page_url": None,
        "source": SOURCE,
        "checked_at": utc_now(),
        "status": "unavailable",
        "http_status": None,
        "include_third_party": third_party,
        "scripts": [],
        "summary": None,
        "local_network": None,
        "ast": None,
        "obfuscation": None,
        "yara": None,
        "threat_findings": None,
        "ioc": None,
        "truncated": False,
        "warnings": [],
        "error": None,
    }


def script_type(value):
    kind = str(value or "").split(";", 1)[0].strip().lower()
    if kind == "module":
        return "module"
    if not kind or kind in SCRIPT_MEDIA_TYPES:
        return "classic"
    return None


def metadata(body, basis, *, deadline=None, cache=None):
    # External bytes are hashed exactly as retrieved. Inline text is parsed
    # HTML source, encoded as UTF-8, not the original response byte slice.
    digest = hashlib.sha256(body).hexdigest()
    if cache is not None and digest in cache:
        analyses = cache[digest]
    else:
        local_network = scan_local_network(body)
        ast = scan_ast(body, deadline=deadline)
        obfuscation = ast.pop("obfuscation", None) or obfuscation_unavailable(
            "JavaScript AST features unavailable"
        )
        analyses = {
            "local_network": local_network,
            "ast": ast,
            "obfuscation": obfuscation,
            "yara": scan_yara(body, deadline=deadline),
            "ioc": scan_iocs(body, deadline=deadline),
        }
        if cache is not None:
            cache[digest] = analyses
    return {"sha256": digest, "size_bytes": len(body), "hash_basis": basis, **analyses}


def summarize(rows, discovered):
    hashes = {row["sha256"] for row in rows if row["sha256"] is not None}
    return {
        "discovered": discovered,
        "collected": sum(
            row["occurrences"] for row in rows if row["status"] == "collected"
        ),
        "unique_contents": len(hashes),
        "not_collected": discovered
        - sum(row["occurrences"] for row in rows if row["status"] == "collected"),
        "inline": sum(row["occurrences"] for row in rows if row["kind"] == "inline"),
        "third_party": sum(
            row["occurrences"] for row in rows if row["scope"] == "cross_origin"
        ),
    }


class Collector:
    def __init__(self, include_third_party=False):
        self.include_third_party = include_third_party
        self.deadline = monotonic() + SOFT_TIMEOUT
        self.robots = {}
        self.downloads = 0
        self.bytes_collected = 0
        self.downloaded = {}
        self.analysis_by_hash = {}

    def ensure_time(self):
        if monotonic() >= self.deadline:
            raise ContentUnavailable("Collection time budget reached")

    def fetch(
        self,
        hostname,
        url,
        limit,
        media_types,
        *,
        allow_downgrade=False,
        allowed_origin=None,
    ):
        """All actual requests use the existing pinned HTTP(S) client."""
        with deadline_scope(expires_at=self.deadline):
            current = normalize_target(hostname, url)
            trail = RedirectTrail(current, MAX_REDIRECTS)
            for hop in trail:
                self.ensure_time()
                parsed = urlsplit(current)
                if allowed_origin is not None and origin_key(parsed) != allowed_origin:
                    raise DestinationBlocked(
                        "Script redirect outside its original origin"
                    )
                key = (hostname, parsed.scheme)
                if key not in self.robots:
                    try:
                        self.robots[key] = load_robots_policy(*key)
                    except (
                        ContentUnavailable,
                        DestinationBlocked,
                        OSError,
                        http.client.HTTPException,
                        ValueError,
                    ) as exc:
                        self.robots[key] = exc
                policy = self.robots[key]
                if isinstance(policy, Exception):
                    raise policy
                check_robots(policy, current)
                self.ensure_time()
                status, body, truncated, location = fetch_document(
                    hostname, current, limit, media_types
                )
                if status not in REDIRECT_CODES:
                    return current, status, body, truncated
                try:
                    target = trail.advance(redirect_target(hostname, current, location))
                except RedirectLimit as exc:
                    raise ContentUnavailable(
                        "Redirect limit reached", code="REDIRECT_LIMIT"
                    ) from exc
                except RedirectLoop as exc:
                    raise ContentUnavailable(
                        "Redirect loop detected", code="REDIRECT_LOOP"
                    ) from exc
                if (
                    parsed.scheme == "https"
                    and urlsplit(target).scheme == "http"
                    and not allow_downgrade
                ):
                    raise DestinationBlocked("HTTPS downgrade redirect not followed")
                current = target
            raise ContentUnavailable("Redirect limit reached")

    def body_metadata(self, body):
        return metadata(
            body, "response_bytes", deadline=self.deadline, cache=self.analysis_by_hash
        )

    def external(self, parsed, page_origin):
        if origin_key(parsed) != page_origin and not self.include_third_party:
            return {
                "status": "skipped",
                "reason": "Cross-origin collection not enabled",
            }
        if page_origin[0] == "https" and parsed.scheme == "http":
            return {"status": "blocked", "reason": "Unencrypted script on HTTPS page"}
        try:
            # This also rejects non-default ports, direct storage endpoints,
            # malformed hostnames, and unapproved/sensitive query parameters.
            url = normalize_target(parsed.hostname, parsed.geturl())
        except (ContentUnavailable, DestinationBlocked, ValueError):
            return {
                "status": "blocked",
                "reason": "Reference rejected by destination policy",
            }
        if url in self.downloaded:
            return self.downloaded[url]
        if self.downloads >= MAX_DOWNLOADS or self.bytes_collected >= TOTAL_LIMIT:
            return {"status": "skipped", "reason": "Collection limit reached"}

        self.downloads += 1
        try:
            self.ensure_time()
            limit = min(SCRIPT_LIMIT, TOTAL_LIMIT - self.bytes_collected)
            final, status, body, truncated = self.fetch(
                parsed.hostname,
                url,
                limit,
                SCRIPT_MEDIA_TYPES,
                allowed_origin=origin_key(parsed),
            )
            if status != 200 or body is None:
                result = {
                    "status": "blocked"
                    if status in (401, 403, 407, 451)
                    else "unavailable",
                    "reason": f"Script unavailable (HTTP {status})",
                    "http_status": status,
                }
            else:
                self.bytes_collected += len(body)
                if truncated:
                    result = {
                        "status": "truncated",
                        "reason": "Script size limit reached",
                        "http_status": status,
                    }
                else:
                    result = {
                        "status": "collected",
                        "reason": None,
                        "final_url": display_reference(urlsplit(final)),
                        "http_status": status,
                        **self.body_metadata(body),
                    }
        except DestinationBlocked:
            result = {
                "status": "blocked",
                "reason": "Destination blocked by public IP or redirect policy",
            }
        except ssl.SSLError:
            result = {"status": "unavailable", "reason": "TLS verification failed"}
        except ContentUnavailable as exc:
            result = {
                "status": "blocked"
                if exc.status == APIStatus.BLOCKED
                else "unavailable",
                "reason": str(exc),
            }
        except (OSError, http.client.HTTPException, ValueError):
            result = {"status": "unavailable", "reason": "Unable to retrieve script"}
        self.downloaded[url] = result
        return result

    def inventory(self, body, page_url, report, *, html_truncated=False):
        from bs4 import BeautifulSoup

        soup = BeautifulSoup(body, "html.parser")
        page_origin = origin_key(urlsplit(page_url))
        base = soup.find("base", href=True)
        parsed_base = parse_http_url(base.get("href"), page_url) if base else None
        base_url = parsed_base.geturl() if parsed_base else page_url
        rows, by_key = [], {}
        discovered = 0
        for index, tag in enumerate(soup.find_all("script"), start=1):
            kind = script_type(tag.get("type"))
            if kind is None:
                continue  # JSON, import maps, and other non-executable blocks.
            discovered += 1
            inline = not tag.has_attr("src")
            parsed = None if inline else parse_http_url(tag.get("src"), base_url)
            raw = tag.get_text().encode("utf-8") if inline else None
            # Hash for internal dedup only; never expose partial HTML hashes.
            key = (
                (kind, "inline", hashlib.sha256(raw).digest())
                if inline
                else (
                    kind,
                    "external",
                    parsed.geturl().split("#", 1)[0] if parsed else index,
                )
            )
            if key in by_key:
                by_key[key]["occurrences"] += 1
                continue
            if len(rows) >= MAX_ROWS:
                report["truncated"] = True
                continue
            row = {
                "index": index,
                "occurrences": 1,
                "kind": "inline" if inline else "external",
                "script_type": kind,
                "url": display_reference(parsed) if parsed else None,
                "final_url": None,
                "scope": "inline"
                if inline
                else (
                    "same_origin"
                    if parsed and origin_key(parsed) == page_origin
                    else "cross_origin"
                    if parsed
                    else "unknown"
                ),
                "hostname": parsed.hostname if parsed else None,
                "sha256": None,
                "size_bytes": None,
                "hash_basis": None,
                "local_network": None,
                "ast": None,
                "obfuscation": None,
                "yara": None,
                "ioc": None,
            }
            if inline:
                if html_truncated or len(raw) > min(
                    SCRIPT_LIMIT, TOTAL_LIMIT - self.bytes_collected
                ):
                    row.update(
                        status="truncated", reason="HTML or script size limit reached"
                    )
                else:
                    self.bytes_collected += len(raw)
                    row.update(
                        status="collected",
                        reason=None,
                        **metadata(
                            raw,
                            "inline_utf8",
                            deadline=self.deadline,
                            cache=self.analysis_by_hash,
                        ),
                    )
            elif parsed is None:
                row.update(
                    status="blocked", reason="Unsupported or invalid script reference"
                )
            else:
                row.update(self.external(parsed, page_origin))
            rows.append(row)
            by_key[key] = row
        report["scripts"] = rows
        report["summary"] = summarize(rows, discovered)
        report["truncated"] |= html_truncated or any(
            row["status"] == "truncated"
            or "limit reached" in (row["reason"] or "").lower()
            for row in rows
        )
        if report["truncated"] or report["summary"]["not_collected"]:
            report["status"] = "partial"
            report["warnings"].append(
                "Some script bodies were not collected; review the per-script status."
            )
        else:
            report["status"] = "ok" if discovered else "no_data"
        report["local_network"] = summarize_local_network(rows, report)
        report["ast"] = summarize_ast(rows, discovered, report["status"] == "partial")
        report["obfuscation"] = summarize_obfuscation(
            rows, discovered, report["status"] == "partial"
        )
        report["yara"] = summarize_yara(rows, discovered, report["status"] == "partial")
        # Aggregate from existing evidence before source-level coverage changes
        # the inventory status. Do not perform another scan or remote lookup.
        report["threat_findings"] = summarize_threat_findings(
            rows, report["summary"], report["status"] == "partial"
        )
        report["ioc"] = summarize_iocs(
            rows, report["summary"], report["status"] == "partial"
        )
        if report["ioc"]["status"] in {"partial", "unavailable"}:
            report["status"] = "partial"
            report["warnings"].append(
                "Indicator extraction coverage is incomplete; review collection and scan status."
            )
        if (
            any(
                report[source]["status"] in {"partial", "unavailable"}
                for source in ("local_network", "ast", "obfuscation", "yara")
            )
            and report["threat_findings"]["status"] == "ok"
        ):
            report["threat_findings"]["status"] = "partial"
        if report["yara"]["status"] in {"partial", "unavailable"}:
            report["status"] = "partial"
            report["warnings"].append(
                "YARA scan coverage is incomplete; review collection and per-script scan status."
            )
        if report["obfuscation"]["status"] in {"partial", "unavailable"}:
            report["status"] = "partial"
            if report["ast"]["status"] not in {"partial", "unavailable"}:
                report["warnings"].append(
                    "Obfuscation analysis is incomplete; review coverage."
                )
        if report["ast"]["status"] in {"partial", "unavailable"}:
            report["status"] = "partial"
            report["warnings"].append(
                "JavaScript AST analysis is incomplete; review per-script parse status."
            )
        if report["local_network"]["limited"]:
            report["status"] = "partial"
            report["warnings"].append(
                "Local network reference scanning was limited by decoding or evidence limits."
            )
        return report


def collect_page(hostname, target, third_party=False):
    report = new_report(hostname, target, third_party)
    collector = Collector(third_party)
    try:
        final, status, body, truncated = collector.fetch(
            hostname, target, HTML_LIMIT, HTML_MEDIA_TYPES
        )
        report["http_status"] = status
        if status != 200 or body is None:
            report["error"] = f"Page unavailable (HTTP {status})"
            report["status"] = (
                "blocked"
                if status in (401, 403, 407, 451)
                else "rate_limited"
                if status == 429
                else "unavailable"
            )
            return report
        report["page_url"] = display_reference(urlsplit(final))
        return collector.inventory(body, final, report, html_truncated=truncated)
    except DestinationBlocked:
        report.update(
            status="blocked",
            error="Destination blocked by public IP or redirect policy",
        )
    except ssl.SSLError:
        report["error"] = "TLS verification failed"
    except ContentUnavailable as exc:
        report["error"] = str(exc)
        report["status"] = exc.status.value
    except (OSError, http.client.HTTPException, ValueError):
        report["error"] = "Unable to retrieve selected page"
    return report


def run_worker(hostname, target, third_party):
    report = new_report(hostname, target, third_party)
    if not WORKERS.acquire(blocking=False):
        report["error"] = "Script collection is busy"
        return report
    try:
        proc = process_runner.run_process(
            [
                sys.executable,
                "-m",
                "services.threat_hunting.script_inventory",
                hostname,
                target,
                "1" if third_party else "0",
            ],
            cwd=Path(__file__).resolve().parents[2],
            timeout=WORKER_TIMEOUT,
        )
        result = process_runner.worker_result(proc, RESULT_PREFIX)
        if (
            result is not None
            and result.get("target_url") == target
            and result.get("hostname") == hostname
            and result.get("include_third_party") == third_party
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
        report["error"] = "Script collection worker failed"
    except subprocess.TimeoutExpired:
        report["error"] = "Script collection timed out"
    except (OSError, ValueError):
        report["error"] = "Unable to run script collection"
    finally:
        WORKERS.release()
    return report


def get_script_inventory(
    hostname, path="/", scheme="https", include_third_party=False, refresh=False
):
    target = validate_page_target(hostname, path, scheme)
    return CACHE.get_or_fetch(
        (target, include_third_party, rule_bundle_cache_key()),
        lambda: run_worker(hostname, target, include_third_party),
        refresh=refresh,
    )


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
