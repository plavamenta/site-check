from unittest.mock import patch

from schemas.script_inventory import ThreatFindingsSummary
from services.threat_hunting import script_inventory as si
from services.threat_hunting.threat_findings import summarize_threat_findings


def row(body=b"const message = 'hello';", index=1, **overrides):
    result = {
        "index": index,
        "kind": "inline",
        "url": None,
        "scope": "inline",
        "occurrences": 1,
        "status": "collected",
        **si.metadata(body, "inline_utf8"),
    }
    result.update(overrides)
    return result


def summary(rows, discovered=None, not_collected=0, incomplete=False):
    return summarize_threat_findings(
        rows,
        {
            "discovered": len(rows) if discovered is None else discovered,
            "not_collected": not_collected,
        },
        incomplete,
    )


def test_correlates_all_sources_without_claiming_malware_or_double_counting_aliases():
    body = (
        b'const docs = ["eval(atob(", "Function(atob("]; fetch("/fixture"); const local="http://localhost:8080"; const long="'
        + b"Z" * 300
        + b'";'
    )
    first = row(body)
    second = {
        **first,
        "index": 2,
        "kind": "external",
        "url": "https://example.test/script.js",
        "scope": "same_origin",
        "occurrences": 3,
    }
    result = summary([first, second], discovered=4)
    assert result["status"] == "ok"
    assert (
        result["unique_scripts"]
        == result["scripts_with_findings"]
        == result["scripts_with_rule_matches"]
        == 1
    )
    assert result["multi_source_scripts"] == 1
    group = result["scripts"][0]
    assert len(group["references"]) == 2
    assert sum(ref["occurrences"] for ref in group["references"]) == 4
    assert set(group["sources_with_findings"]) == {
        "ast",
        "local_network",
        "obfuscation",
        "yara",
    }
    assert all(count >= 1 for count in result["source_counts"].values())
    assert result["finding_records"] == len(group["findings"])
    assert len({finding["id"] for finding in group["findings"]}) == len(
        group["findings"]
    )
    assert group["yara_ruleset_sha256"] == first["yara"]["ruleset_sha256"]
    for finding in group["findings"]:
        if finding["source"] != "yara":
            assert finding["review_priority"] == "informational"
            assert finding["classification"] == "observation"
            assert finding["confidence"] == "unspecified"
    match = next(item for item in group["findings"] if item["source"] == "yara")
    assert match["first_sampled_offset"] is not None and match["matched_patterns"] == 2
    assert (
        match["classification"] == "heuristic"
        and match["review_priority"] == "medium"
        and match["confidence"] == "medium"
    )
    assert match["occurrences"] is None and match["first_line"] is None
    local = next(
        item for item in group["findings"] if item["source"] == "local_network"
    )
    assert local["local_reference"]["host"] == "localhost"
    assert local["local_reference"]["port"] == 8080
    assert "Z" * 300 not in str(result) and "/fixture" not in str(result)
    assert "score" not in result and "verdict" not in group
    assert (
        ThreatFindingsSummary.model_validate(result).scripts[0].sha256
        == first["sha256"]
    )


def test_distinguishes_no_observations_from_incomplete_coverage():
    complete = row()
    assert not complete["ast"]["observations"]
    assert not complete["yara"]["matches"]
    timed_out = row(
        b"const other = 2;",
        index=2,
        yara={
            "status": "unavailable",
            "reason": "timeout",
            "ruleset_sha256": None,
            "matches": [],
            "evidence_limited": False,
        },
    )
    result = summary([complete, timed_out])
    assert result["status"] == "partial"
    assert result["incomplete_scripts"] == 1
    assert result["fully_inspected_without_findings"] == 1
    assert result["scripts_with_findings"] == 0
    partial = next(
        group for group in result["scripts"] if group["sha256"] == timed_out["sha256"]
    )
    assert (
        partial["coverage"]["yara"] == "unavailable"
        and partial["coverage_status"] == "partial"
    )


def test_incomplete_local_observations_preserved_in_review_queue():
    fixture = row(b'const local = "http://127.0.0.1:8080";')
    fixture["local_network"]["limited"] = True
    result = summary([fixture])
    assert result["status"] == "partial"
    assert result["scripts_with_only_observations"] == 1
    assert result["scripts_with_rule_matches"] == 0
    group = result["scripts"][0]
    assert group["coverage"]["local_network"] == "partial"
    evidence = next(
        item for item in group["findings"] if item["source"] == "local_network"
    )
    assert evidence["source_status"] == "partial"


def test_uncollected_and_empty_reports_are_not_confused():
    assert summary([])["status"] == "no_data"
    assert (
        summary([], discovered=1, not_collected=1, incomplete=True)["status"]
        == "unavailable"
    )
    skipped = {"sha256": None, "status": "skipped"}
    result = summary([row(), skipped], not_collected=1, incomplete=True)
    assert result["status"] == "partial"
    assert result["unique_scripts"] == 1
    assert result["uncollected_references"] == 1
    assert result["fully_inspected_without_findings"] == 1
    unscanned = row(local_network=None, ast=None, obfuscation=None, yara=None)
    assert summary([unscanned])["status"] == "unavailable"


def test_yara_without_strings_and_offset_zero_remain_valid():
    scan = row()
    scan["yara"]["matches"] = [
        {
            "namespace": "local",
            "rule": "custom",
            "title": "Custom rule",
            "description": "",
            "classification": "signature",
            "priority": "high",
            "confidence": "medium",
            "evidence": [],
        },
        {
            "namespace": "local",
            "rule": "offset",
            "title": "Offset-zero rule",
            "description": "",
            "classification": "heuristic",
            "priority": "low",
            "confidence": "unspecified",
            "evidence": [
                {
                    "pattern": "$a",
                    "samples": [{"offset": 0, "length": 3}],
                    "occurrences": 1,
                }
            ],
        },
    ]
    result = summary([scan])
    findings = result["scripts"][0]["findings"]
    assert findings[0]["rule_id"] == "local:custom"
    assert findings[0]["matched_patterns"] == 0
    assert findings[0]["first_sampled_offset"] is None
    assert findings[0]["review_priority"] == "high"
    assert findings[1]["first_sampled_offset"] == 0


def test_aggregation_reuses_existing_scans_only():
    fixture = row(b"const sample = 'hello';")
    with (
        patch.object(si, "scan_ast", side_effect=AssertionError),
        patch.object(si, "scan_yara", side_effect=AssertionError),
    ):
        assert summary([fixture])["status"] == "ok"
