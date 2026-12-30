import hashlib
from unittest.mock import patch

import pytest
from fastapi import HTTPException

from routers import threat_hunting
from schemas.api import APIResponse
from schemas.script_inventory import ScriptInventoryData
from services.common.network import DestinationBlocked
from services.discovery.content_discovery import ContentUnavailable
from services.threat_hunting import script_inventory as si

HOST = "example.com"
TARGET = "https://example.com/products/"
JS = b"console.log('fixture');"


def run(html, resources=None, third_party=False, *, truncated=False):
    calls = []
    resources = resources or {}

    def fetch(host, url, limit, media):
        calls.append((host, url, limit, media))
        if url == TARGET:
            return 200, html, truncated, None
        return resources.get(url, (200, JS, False, None))

    with (
        patch.object(si, "load_robots_policy", return_value=None),
        patch.object(si, "fetch_document", side_effect=fetch),
    ):
        result = si.collect_page(HOST, TARGET, third_party)
    return result, calls


def test_inline_and_external_hashes_deduplicated_without_raw_source_or_queries():
    html = b"""<script>const a = 5;</script><script>const a = 5;</script>
    <script type="application/ld+json">{"test":true}</script>
    <script src="../main.js?lang=en"></script><script src="../main.js?lang=en#x"></script>
    <script type=module src="../main.js?lang=en"></script>"""
    report, calls = run(html)
    assert report["status"] == "ok"
    assert report["summary"] == {
        "discovered": 5,
        "collected": 5,
        "unique_contents": 2,
        "not_collected": 0,
        "inline": 2,
        "third_party": 0,
    }
    inline, external, module = report["scripts"]
    assert inline["sha256"] == hashlib.sha256(b"const a = 5;").hexdigest()
    assert inline["hash_basis"] == "inline_utf8" and inline["occurrences"] == 2
    assert external["sha256"] == hashlib.sha256(JS).hexdigest()
    assert external["url"] == "https://example.com/main.js"
    assert external["hash_basis"] == "response_bytes" and external["occurrences"] == 2
    assert module["sha256"] == external["sha256"]
    assert len(calls) == 2
    assert "const a" not in str(report) and "console.log" not in str(report)
    assert "lang=en" not in str(report)


def test_cross_origin_opt_in_and_unapproved_queries_are_not_fetched():
    html = b"""<base href="https://cdn.example.org/assets/"><script src="lib.js"></script>
    <script src="https://example.com/lib.js?token=secret"></script>
    <script src="http://example.com/plain.js"></script>
    <script src="data:text/javascript,abc"></script>"""
    report, calls = run(html)
    assert report["status"] == "partial"
    assert len(calls) == 1
    assert [row["status"] for row in report["scripts"]] == [
        "skipped",
        "blocked",
        "skipped",
        "blocked",
    ]
    report, calls = run(html, third_party=True)
    assert [row["status"] for row in report["scripts"]] == [
        "collected",
        "blocked",
        "blocked",
        "blocked",
    ]
    assert [call[1] for call in calls] == [
        TARGET,
        "https://cdn.example.org/assets/lib.js",
    ]
    assert "secret" not in str(report)


@pytest.mark.parametrize(
    "reference",
    [
        "https://127.0.0.1/test.js",
        "https://example.com:8443/test.js",
        "https://user:pass@example.com/test.js",
    ],
)
def test_unsafe_script_references_never_fetched(reference):
    report, calls = run(
        f'<script src="{reference}"></script>'.encode(), third_party=True
    )
    assert report["scripts"][0]["status"] == "blocked"
    assert len(calls) == 1


def test_external_redirect_outside_host_and_downgrade_blocked():
    url = "https://example.com/redirect.js"
    for location in ("https://outside.example.org/x.js", "http://example.com/x.js"):
        report, calls = run(
            b'<script src="/redirect.js"></script>',
            {url: (302, None, False, location)},
            third_party=True,
        )
        assert report["scripts"][0]["status"] in {"blocked", "unavailable"}
        assert report["scripts"][0]["sha256"] is None
        assert len(calls) == 2


def test_public_ip_rejection_and_robots_policy_prevent_script_fetch():
    def fetch(host, url, *args):
        if url == TARGET:
            return (
                200,
                b'<script src="https://cdn.example.org/x.js"></script>',
                False,
                None,
            )
        raise DestinationBlocked("private")

    with (
        patch.object(si, "load_robots_policy", return_value=None),
        patch.object(si, "fetch_document", side_effect=fetch),
    ):
        report = si.collect_page(HOST, TARGET, True)
    assert report["scripts"][0]["status"] == "blocked"

    def robots(host, scheme):
        if host != HOST:
            raise ContentUnavailable(
                "Policy refused this script", si.APIStatus.BLOCKED, "POLICY_BLOCKED"
            )

    with (
        patch.object(si, "load_robots_policy", side_effect=robots),
        patch.object(si, "fetch_document", side_effect=fetch) as request,
    ):
        report = si.collect_page(HOST, TARGET, True)
    assert request.call_count == 1
    assert report["scripts"][0]["status"] == "blocked"


def test_truncated_content_has_no_complete_hash_and_partial_status():
    report, _ = run(
        b'<script>test</script><script src="/large.js"></script>',
        {"https://example.com/large.js": (200, JS, True, None)},
        truncated=True,
    )
    assert report["status"] == "partial"
    assert report["truncated"]
    assert all(row["sha256"] is None for row in report["scripts"])
    assert report["summary"]["not_collected"] == 2


def test_row_and_download_limits_are_explicit():
    with patch.object(si, "MAX_ROWS", 3), patch.object(si, "MAX_DOWNLOADS", 1):
        report, calls = run(
            b'<script src="/a.js"></script><script src="/b.js"></script>'
            b'<script>test</script><script src="/c.js"></script>'
        )
    assert len(calls) == 2 and len(report["scripts"]) == 3
    assert report["summary"]["discovered"] == 4
    assert report["summary"]["not_collected"] == 2
    assert report["truncated"] and report["status"] == "partial"


def test_no_scripts_is_distinct_from_page_failure():
    report, _ = run(b'<script type="application/json">{}</script>')
    assert report["status"] == "no_data" and report["summary"]["discovered"] == 0
    with (
        patch.object(si, "load_robots_policy", return_value=None),
        patch.object(si, "fetch_document", return_value=(403, None, False, None)),
    ):
        report = si.collect_page(HOST, TARGET)
    assert report["status"] == "blocked" and report["summary"] is None


def test_router_contract_and_invalid_path():
    report, _ = run(b"<script>test</script>")
    with patch.object(threat_hunting, "get_script_inventory", return_value=report):
        result = threat_hunting.script_inventory(HOST, "/products/")
    parsed = APIResponse[ScriptInventoryData].model_validate(result)
    assert parsed.data.scripts[0].sha256 and parsed.status.value == "ok"
    with pytest.raises(HTTPException) as exc:
        threat_hunting.script_inventory(HOST, "//other.example.org/")
    assert exc.value.status_code == 400


def test_cache_isolated_by_collection_permission():
    with patch.object(
        si, "CACHE", si.TTLCache(ttl=60, max_entries=4, cacheable=lambda r: True)
    ):
        with patch.object(
            si,
            "run_worker",
            side_effect=lambda host, target, mode: {
                "status": "ok",
                "include_third_party": mode,
            },
        ) as worker:
            assert si.get_script_inventory(HOST)["cached"] is False
            assert si.get_script_inventory(HOST)["cached"] is True
            assert (
                si.get_script_inventory(HOST, include_third_party=True)["cached"]
                is False
            )
            assert worker.call_count == 2


def test_ast_report_preserves_collection_and_deduplicates_aliases():
    body = b'fetch("/fixture");'
    report, _ = run(
        b"<script>" + body + b'</script><script src="/same.js"></script>',
        {"https://example.com/same.js": (200, body, False, None)},
    )
    assert report["status"] == "ok"
    assert report["summary"]["collected"] == 2
    assert report["ast"]["parsed_scripts"] == 1
    assert report["ast"]["pattern_occurrences"] == 1
    assert report["scripts"][0]["ast"] == report["scripts"][1]["ast"]
    assert ScriptInventoryData.model_validate(report).ast.complete_scripts == 1
    assert "/fixture" not in str(report)


def test_ast_failure_does_not_remove_inventory_or_local_scan():
    with patch.object(si, "scan_ast", return_value=si.scan_ast(b"\xff")):
        report, _ = run(b'<script>const url = "http://localhost:8080";</script>')
    assert report["status"] == "partial"
    assert report["summary"]["collected"] == 1
    assert report["scripts"][0]["sha256"]
    assert report["ast"]["status"] == "unavailable"
    assert report["local_network"]["distinct_hosts"] == 1
    assert not report["truncated"]


def test_obfuscation_inventory_api_and_skipped_content():
    body = b'const data = "' + b"Z" * 300 + b'";'
    report, calls = run(
        b"<script>"
        + body
        + b'</script><script src="/same.js"></script><script src="https://cdn.example.org/skip.js"></script>',
        {"https://example.com/same.js": (200, body, False, None)},
    )
    assert len(calls) == 2
    assert report["summary"]["collected"] == 2
    assert report["obfuscation"]["status"] == "partial"
    assert report["obfuscation"]["scripts_with_indicators"] == 1
    assert report["scripts"][0]["obfuscation"] == report["scripts"][1]["obfuscation"]
    assert report["scripts"][2]["obfuscation"] is None
    parsed = ScriptInventoryData.model_validate(report)
    assert parsed.obfuscation.analyzed_scripts == 1
    assert parsed.scripts[0].obfuscation.metrics.max_string_bytes == 300
    assert "Z" * 300 not in str(report)


def test_yara_api_and_independent_scan_status():
    body = b"const = ; // eval( atob("
    report, calls = run(
        b"<script>"
        + body
        + b'</script><script src="/same.js"></script><script src="https://cdn.example.org/skip.js"></script>',
        {"https://example.com/same.js": (200, body, False, None)},
    )
    assert len(calls) == 2
    assert report["summary"]["collected"] == 2
    assert report["scripts"][0]["ast"]["status"] == "partial"
    assert report["scripts"][0]["yara"]["status"] == "ok"
    assert report["scripts"][2]["yara"] is None
    assert report["yara"]["status"] == "partial"
    parsed = ScriptInventoryData.model_validate(report)
    assert parsed.yara.scanned_scripts == 1
    assert parsed.yara.rule_matches == 1


def test_invalid_yara_rules_do_not_erase_collection_or_ast():
    from services.threat_hunting.yara_detection import unavailable

    with patch.object(si, "scan_yara", return_value=unavailable("Invalid rules")):
        report, _ = run(b'<script>const hello = "fixture";</script>')
    assert report["status"] == "partial"
    assert report["summary"]["collected"] == 1
    assert report["ast"]["status"] == "ok"
    assert report["yara"]["status"] == "unavailable"
    assert report["scripts"][0]["yara"]["reason"] == "Invalid rules"


def test_consolidated_threat_findings_api_matches_unique_inventory_and_coverage():
    body = b'const docs = ["eval(atob("]; const local = "http://localhost:8080";'
    report, calls = run(
        b"<script>"
        + body
        + b'</script><script src="/same.js"></script><script src="https://cdn.example.org/skip.js"></script>',
        {"https://example.com/same.js": (200, body, False, None)},
    )
    assert len(calls) == 2
    parsed = ScriptInventoryData.model_validate(report)
    aggregate = parsed.threat_findings
    assert aggregate.status == "partial"
    assert aggregate.unique_scripts == parsed.summary.unique_contents == 1
    assert aggregate.scripts_with_rule_matches == parsed.yara.scripts_with_matches == 1
    assert aggregate.uncollected_references == 1
    assert set(aggregate.scripts[0].sources_with_findings) == {"local_network", "yara"}
    assert aggregate.scripts[0].coverage_status == "ok"
    assert len(aggregate.scripts[0].references) == 2


def test_ioc_result_uses_collected_script_hashes_and_preserves_existing_findings():
    body = b'const ref="https://example.org/api?token=not_exported";'
    report, calls = run(
        b"<script>"
        + body
        + b'</script><script src="/same.js"></script><script src="https://cdn.example.org/skip.js"></script>',
        {"https://example.com/same.js": (200, body, False, None)},
    )
    assert len(calls) == 2
    parsed = ScriptInventoryData.model_validate(report)
    assert parsed.ioc.status == "partial"
    assert parsed.ioc.distinct_indicators == 2
    assert parsed.ioc.analyzed_scripts == 1
    assert parsed.ioc.uncollected_references == 1
    assert parsed.scripts[0].ioc == parsed.scripts[1].ioc
    assert parsed.scripts[2].ioc is None
    assert parsed.threat_findings.scripts_with_findings == 0
    assert "not_exported" not in str(report)
