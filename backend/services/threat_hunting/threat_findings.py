"""Correlate already collected static observations by content identity.

No new retrieval, code execution, malware verdict or combined risk score.
Source matches are retained separately because their evidence can overlap.
"""

import hashlib
import json
from collections import Counter

SOURCES = ("local_network", "ast", "obfuscation", "yara")
PRIORITIES = ("high", "medium", "low", "informational", "unspecified")
SCHEMA_VERSION = 1


def source_status(source, scan):
    if scan is None:
        return "unavailable"
    if source == "local_network":
        return "partial" if scan["limited"] else "ok"
    return scan["status"]


def observation(
    source,
    identifier,
    title,
    description,
    category,
    coverage,
    *,
    first_line=None,
    occurrences=None,
    local_reference=None,
):
    return {
        "id": source + ":" + identifier,
        "source": source,
        "rule_id": identifier,
        "title": title,
        "description": description,
        "category": category,
        "classification": "observation",
        "review_priority": "informational",
        "confidence": "unspecified",
        "source_status": coverage,
        "first_line": first_line,
        "occurrences": occurrences,
        "local_reference": local_reference,
        "matched_patterns": None,
        "first_sampled_offset": None,
    }


def findings_for(row, coverage):
    """Project source records without copying script text or matched bytes."""
    findings = []
    local = row.get("local_network") or {}
    for ref in local.get("references", []):
        identity = json.dumps(
            [ref["host"], ref["scheme"], ref["port"], ref["kind"]],
            separators=(",", ":"),
        )
        identifier = hashlib.sha256(identity.encode()).hexdigest()
        item = observation(
            "local_network",
            identifier,
            "Local network reference",
            "Literal reference to a local or non-public destination; no connection is established by this evidence.",
            ref["category"],
            coverage["local_network"],
            first_line=ref["first_line"],
            occurrences=ref["occurrences"],
            local_reference=ref,
        )
        item["rule_id"] = "local_network_reference"
        findings.append(item)
    for item in (row.get("ast") or {}).get("observations", []):
        findings.append(
            observation(
                "ast",
                item["id"],
                item["label"],
                "Recognized JavaScript syntax; the referenced API and runtime behavior are not resolved.",
                item["category"],
                coverage["ast"],
                first_line=item["first_line"],
                occurrences=item["occurrences"],
            )
        )
    for item in (row.get("obfuscation") or {}).get("indicators", []):
        findings.append(
            observation(
                "obfuscation",
                item["id"],
                item["label"],
                item["criterion"],
                item["category"],
                coverage["obfuscation"],
                first_line=item["first_line"],
                occurrences=item["occurrences"],
            )
        )
    yara = row.get("yara") or {}
    if coverage["yara"] == "ok":
        for match in yara.get("matches", []):
            identifier = match["namespace"] + ":" + match["rule"]
            evidence = match["evidence"]
            offsets = [
                sample["offset"]
                for pattern in evidence
                for sample in pattern["samples"]
            ]
            findings.append(
                {
                    "id": "yara:" + identifier,
                    "source": "yara",
                    "rule_id": identifier,
                    "title": match["title"],
                    "description": match["description"],
                    "category": "rule_match",
                    "classification": match["classification"],
                    "review_priority": match["priority"],
                    "confidence": match["confidence"],
                    "source_status": coverage["yara"],
                    "first_line": None,
                    # Pattern occurrences cannot be meaningfully added into one count.
                    "occurrences": None,
                    "local_reference": None,
                    "matched_patterns": len(evidence),
                    "first_sampled_offset": min(offsets) if offsets else None,
                    "rule_category": match.get("category"),
                    "rule_author": match.get("author"),
                    "rule_reference": match.get("reference"),
                    "rule_license": match.get("license"),
                    "rule_license_url": match.get("license_url"),
                    "rule_version": match.get("version"),
                }
            )
    # Stable source identities prevent duplicate rows without pretending
    # observations from different methods are independent confirmations.
    return list({item["id"]: item for item in findings}.values())


def summarize_threat_findings(rows, inventory, collection_incomplete):
    groups = {}
    for row in rows:
        digest = row.get("sha256")
        if not digest or row["status"] != "collected":
            continue
        ref = {
            key: row[key] for key in ("index", "kind", "url", "scope", "occurrences")
        }
        if digest in groups:
            groups[digest]["references"].append(ref)
            continue
        coverage = {
            source: source_status(source, row.get(source)) for source in SOURCES
        }
        coverage_status = (
            "ok"
            if all(value == "ok" for value in coverage.values())
            else "partial"
            if any(value in {"ok", "partial"} for value in coverage.values())
            else "unavailable"
        )
        findings = findings_for(row, coverage)
        findings.sort(
            key=lambda item: (
                item["source"] != "yara",
                PRIORITIES.index(item["review_priority"]),
                item["source"],
                item["id"],
            )
        )
        groups[digest] = {
            "sha256": digest,
            "size_bytes": row["size_bytes"],
            "references": [ref],
            "coverage": coverage,
            "coverage_status": coverage_status,
            "yara_ruleset_sha256": (row.get("yara") or {}).get("ruleset_sha256"),
            "findings": findings,
            "sources_with_findings": [
                source
                for source in SOURCES
                if any(item["source"] == source for item in findings)
            ],
            "has_rule_matches": any(item["source"] == "yara" for item in findings),
        }
    scripts = sorted(
        groups.values(),
        key=lambda group: (
            not group["has_rule_matches"],
            not bool(group["findings"]),
            group["coverage_status"] == "ok",
            group["references"][0]["index"],
        ),
    )
    source_counts = Counter(
        item["source"] for group in scripts for item in group["findings"]
    )
    incomplete = sum(group["coverage_status"] != "ok" for group in scripts)
    with_findings = sum(bool(group["findings"]) for group in scripts)
    with_matches = sum(group["has_rule_matches"] for group in scripts)
    if not inventory["discovered"] and not collection_incomplete:
        status = "no_data"
    elif not any(group["coverage_status"] != "unavailable" for group in scripts):
        status = "unavailable"
    elif collection_incomplete or incomplete:
        status = "partial"
    else:
        status = "ok"
    return {
        "schema_version": SCHEMA_VERSION,
        "status": status,
        "unique_scripts": len(scripts),
        "scripts_with_findings": with_findings,
        "scripts_with_rule_matches": with_matches,
        "scripts_with_only_observations": with_findings - with_matches,
        "fully_inspected_without_findings": sum(
            group["coverage_status"] == "ok" and not group["findings"]
            for group in scripts
        ),
        "multi_source_scripts": sum(
            len(group["sources_with_findings"]) > 1 for group in scripts
        ),
        "incomplete_scripts": incomplete,
        "uncollected_references": inventory["not_collected"],
        "finding_records": sum(source_counts.values()),
        "source_counts": {source: source_counts[source] for source in SOURCES},
        "scripts": scripts,
    }
