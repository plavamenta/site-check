"""Bounded local YARA-X scans over original collected script bytes.

Rules are trusted local operator files, not accepted from target pages or API
requests. Only rule metadata, pattern IDs, counts and sampled offsets leave
the worker; no matched bytes or executable content is returned.
"""

import hashlib
import re
from functools import lru_cache
from importlib.metadata import version
from pathlib import Path
from time import monotonic

RULES_DIR = Path(__file__).with_name("yara_rules")
MAX_RULE_FILES = 16
MAX_RULE_BYTES = 256 * 1024
MAX_RULES = 128
MAX_PATTERNS_PER_RULE = 32
MAX_SCRIPT_BYTES = 512 * 1024
SCAN_TIMEOUT = 1  # native engine seconds, alongside worker deadline
OFFSET_SAMPLES = 4
MAX_OFFSET_SAMPLES_PER_SCRIPT = 128
NAMESPACE = re.compile(r"[A-Za-z_][A-Za-z0-9_]{0,63}")


class RulesetError(Exception):
    pass


def read_rule_bundle():
    """Read a bounded, deterministic, flat set of trusted source rules."""
    try:
        paths = sorted(
            path
            for path in RULES_DIR.iterdir()
            if path.suffix.lower() in {".yar", ".yara"}
        )
        if not paths or len(paths) > MAX_RULE_FILES:
            raise RulesetError("No rules or too many local YARA rule files")
        sources = []
        namespaces = set()
        size = 0
        digest = hashlib.sha256()
        for path in paths:
            namespace = path.stem
            if (
                path.is_symlink()
                or not path.is_file()
                or not NAMESPACE.fullmatch(namespace)
                or namespace in namespaces
            ):
                raise RulesetError(
                    "Invalid local YARA rule filename or duplicate namespace"
                )
            namespaces.add(namespace)
            with path.open("rb") as handle:
                body = handle.read(MAX_RULE_BYTES - size + 1)
            size += len(body)
            if size > MAX_RULE_BYTES:
                raise RulesetError("Local YARA rule source size limit reached")
            digest.update(
                namespace.encode("ascii")
                + b"\0"
                + str(len(body)).encode("ascii")
                + b"\0"
                + body
            )
            sources.append((namespace, body.decode("utf-8-sig")))
        return digest.hexdigest(), tuple(sources)
    except (OSError, UnicodeError) as exc:
        raise RulesetError("Unable to read local YARA rule files") from exc


def rule_bundle_cache_key():
    """Rule changes invalidate otherwise reusable script reports."""
    try:
        return read_rule_bundle()[0]
    except RulesetError:
        return "rules-unavailable"


def safe_text(value, fallback="", max_length=300):
    return value[:max_length] if isinstance(value, str) else fallback


def rule_metadata(rule):
    meta = dict(rule.metadata)
    classification = meta.get("classification")
    if classification not in ("heuristic", "signature"):
        classification = "unspecified"
    priority = meta.get("priority")
    if priority not in ("informational", "low", "medium", "high"):
        priority = "unspecified"
    confidence = meta.get("confidence")
    if confidence not in ("low", "medium", "high"):
        confidence = "unspecified"
    return {
        "namespace": rule.namespace,
        "rule": rule.identifier,
        "title": safe_text(meta.get("title"), rule.identifier, 120),
        "description": safe_text(meta.get("description")),
        "classification": classification,
        "priority": priority,
        "confidence": confidence,
        "tags": list(rule.tags[:16]),
        # Trusted local rule provenance accompanies both the catalog and matches.
        "category": safe_text(meta.get("category"), None, 120),
        "author": safe_text(meta.get("author"), None, 240),
        "reference": safe_text(meta.get("reference"), None, 500),
        "license": safe_text(meta.get("license"), None, 120),
        "license_url": safe_text(meta.get("license_url"), None, 500),
        "version": safe_text(meta.get("version"), None, 80),
    }


@lru_cache(maxsize=1)
def compile_bundle(fingerprint, sources):
    try:
        import yara_x
    except (ImportError, OSError) as exc:
        raise RulesetError(
            "YARA-X engine unavailable; install backend requirements"
        ) from exc
    compiler = yara_x.Compiler()
    compiler.enable_includes(False)
    try:
        for namespace, source in sources:
            compiler.new_namespace(namespace)
            compiler.add_source(source, origin=namespace)
        # Do not silently drop invalid or potentially slow operator rules.
        if compiler.errors() or compiler.warnings():
            raise RulesetError("Local YARA rules have compiler errors or warnings")
        compiled = compiler.build()
        if compiled.imports():
            raise RulesetError(
                "YARA module imports are not enabled for JavaScript scanning"
            )
        catalog = []
        for rule in compiled:
            if len(catalog) >= MAX_RULES or len(rule.patterns) > MAX_PATTERNS_PER_RULE:
                raise RulesetError("Local YARA rule or pattern limit reached")
            catalog.append(rule_metadata(rule))
        if not catalog:
            raise RulesetError("No compiled YARA rules")
        info = {
            "ruleset_sha256": fingerprint,
            "engine": "YARA-X",
            "engine_version": version("yara-x"),
            "rules_loaded": len(catalog),
            "rules": catalog,
        }
        return compiled, info
    except yara_x.CompileError as exc:
        raise RulesetError("Local YARA rule compilation failed") from exc


@lru_cache(maxsize=1)
def worker_ruleset_outcome():
    # The worker uses one immutable snapshot. Cache failures too so a broken
    # operator ruleset is not recompiled for every script.
    try:
        compiled, info = compile_bundle(*read_rule_bundle())
        return compiled, info, None
    except RulesetError as exc:
        return None, None, str(exc)
    except (OSError, ValueError, RuntimeError, ImportError):
        return None, None, "YARA-X initialization failed"


def worker_ruleset():
    compiled, info, error = worker_ruleset_outcome()
    if error:
        raise RulesetError(error)
    return compiled, info


def unavailable(reason, info=None):
    return {
        "status": "unavailable",
        "reason": reason,
        "ruleset_sha256": info["ruleset_sha256"] if info else None,
        "matches": [],
        "evidence_limited": False,
    }


def scan_yara(body, *, deadline=None):
    """Evaluate YARA conditions even when JavaScript AST parsing fails."""
    if len(body) > MAX_SCRIPT_BYTES:
        return unavailable("Script exceeds YARA analysis size limit")
    if deadline is not None and deadline - monotonic() < SCAN_TIMEOUT:
        return unavailable("YARA analysis time budget reached")
    try:
        compiled, info = worker_ruleset()
    except RulesetError as exc:
        return unavailable(str(exc))
    except (OSError, ValueError, RuntimeError):
        return unavailable("YARA-X initialization failed")
    if deadline is not None and deadline - monotonic() < SCAN_TIMEOUT:
        return unavailable("YARA analysis time budget reached", info)
    import yara_x

    try:
        scanner = yara_x.Scanner(compiled)
        scanner.set_timeout(SCAN_TIMEOUT)
        result = scanner.scan(body)
        matches = []
        limited = False
        remaining_samples = MAX_OFFSET_SAMPLES_PER_SCRIPT
        for rule in result.matching_rules:
            evidence = []
            for pattern in rule.patterns:
                instances = pattern.matches
                if not instances:
                    continue
                sample_count = min(len(instances), OFFSET_SAMPLES, remaining_samples)
                limited |= len(instances) > sample_count
                remaining_samples -= sample_count
                evidence.append(
                    {
                        "pattern": pattern.identifier,
                        "occurrences": len(instances),
                        "samples": [
                            {"offset": match.offset, "length": match.length}
                            for match in instances[:sample_count]
                        ],
                    }
                )
            matches.append({**rule_metadata(rule), "evidence": evidence})
        return {
            "status": "ok",
            "reason": None,
            "ruleset_sha256": info["ruleset_sha256"],
            "matches": matches,
            "evidence_limited": limited,
        }
    except yara_x.TimeoutError:
        return unavailable("YARA scan timed out", info)
    except (yara_x.ScanError, OSError, ValueError, RuntimeError):
        return unavailable("YARA-X could not complete the scan", info)


def summarize_yara(rows, discovered, collection_incomplete):
    """Count matching rules per unique script, not per URL or match offset."""
    unique = {row["sha256"]: row["yara"] for row in rows if row.get("yara") is not None}
    scanned = [scan for scan in unique.values() if scan["status"] == "ok"]
    failed = len(unique) - len(scanned)
    if not discovered and not collection_incomplete:
        status = "no_data"
    elif not scanned:
        status = "unavailable"
    elif collection_incomplete or failed:
        status = "partial"
    else:
        status = "ok"
    fingerprints = {
        scan["ruleset_sha256"] for scan in unique.values() if scan["ruleset_sha256"]
    }
    info = None
    if len(fingerprints) == 1:
        try:
            _, candidate = worker_ruleset()
            if candidate["ruleset_sha256"] in fingerprints:
                info = candidate
        except RulesetError:
            pass
    if scanned and (len(fingerprints) != 1 or info is None):
        status = "partial"
    matches = [match for scan in scanned for match in scan["matches"]]
    return {
        "status": status,
        "ruleset": info,
        "scanned_scripts": len(scanned),
        "unavailable_scripts": failed,
        "scripts_with_matches": sum(bool(scan["matches"]) for scan in scanned),
        "distinct_rules_matched": len(
            {(match["namespace"], match["rule"]) for match in matches}
        ),
        "rule_matches": len(matches),
        "evidence_limited": any(scan["evidence_limited"] for scan in scanned),
    }
