from time import monotonic
from unittest.mock import patch

import pytest
import yara_x

from schemas.script_inventory import YARAScriptScan, YARASummary
from services.threat_hunting import script_inventory as si
from services.threat_hunting import yara_detection as yd


def rules(scan):
    return {match["rule"]: match for match in scan["matches"]}


@pytest.mark.parametrize(
    ("fixture", "rule"),
    [
        (b"// inert pattern fixture: eval(atob(", "JS_Dynamic_Code_Decoding"),
        (
            b'// inert pattern fixture: input[type=password] | addEventListener("submit" | preventDefault( | field.value | fetch("https://example.test/',
            "JS_Form_Input_Network",
        ),
        (
            b'// inert pattern fixture: cardnumber | cvv | addEventListener("submit" | field.value | fetch("https://example.test/',
            "JS_Payment_Fields_Network",
        ),
        (
            b'// inert pattern fixture: createElement("script" | node.src = atob( | appendChild(',
            "JS_Dynamic_Script_Decoding",
        ),
        (
            b"// inert pattern fixture: PowerShell | EncodedCommand | new Blob( | createObjectURL( | node.download=",
            "JS_Windows_Command_References",
        ),
        (
            b'// inert pattern fixture: encodeURIComponent(document.cookie | fetch("https://example.test/',
            "JS_Cookie_Collection_Network",
        ),
        (
            b'// inert pattern fixture: localStorage.getItem("access_token" | JSON.stringify( | fetch("https://example.test/',
            "JS_Storage_Token_Network",
        ),
        (
            b'// inert pattern fixture: addEventListener("keydown" | e.key | buffer.push( | sendBeacon("https://example.test/',
            "JS_Keyboard_Event_Collection_Network",
        ),
        (
            b'// inert pattern fixture: addEventListener("submit" | preventDefault( | form.action="https://example.test/ | form.submit(',
            "JS_Form_Action_Rewrite",
        ),
        (
            b'// inert pattern fixture: navigator.clipboard.readText( | JSON.stringify( | fetch("https://example.test/',
            "JS_Clipboard_Read_Network",
        ),
        (
            b"// inert pattern fixture: ethereum.request = function( | eth_sendTransaction | text.replace( | XMLHttpRequest",
            "JS_Wallet_Provider_Request_Override",
        ),
        (
            b"// inert pattern fixture: window.fetch = | XMLHttpRequest.prototype.open = | password",
            "JS_Network_API_Hooks_Sensitive_Data",
        ),
        (
            b'// inert pattern fixture: createElement("iframe" | frame.src="https://example.test/ | frame.style.display="none" | appendChild(',
            "JS_Hidden_Remote_Iframe",
        ),
        (
            b"// inert pattern fixture: location.href=atob(",
            "JS_Decoded_Location_Redirect",
        ),
        (
            b"// inert pattern fixture: atob( | new Blob( | createObjectURL( | element.download= | element.click(",
            "JS_Decoded_Blob_Download",
        ),
        (
            b'// inert pattern fixture: fetch("https://example.test/ | response.text() | eval(source)',
            "JS_Remote_Text_Dynamic_Code",
        ),
        (
            b"// inert pattern fixture: new WebSocket( | socket.onmessage= | eval(evt.data)",
            "JS_WebSocket_Message_Dynamic_Code",
        ),
        (
            b'// inert pattern fixture: window.addEventListener("message" | eval(evt.data)',
            "JS_PostMessage_Dynamic_Code",
        ),
        (
            b"// inert pattern fixture: node.innerHTML=atob( | input[type=password]",
            "JS_Decoded_HTML_Insertion",
        ),
        (
            b"// inert pattern fixture: input[type=password] | field.value | https://api.telegram.org/bot | fetch(",
            "JS_Sensitive_Input_ThirdParty_Collection",
        ),
        (
            b'// inert pattern fixture: navigator.webdriver | debugger; | createElement("script" | node.src="https://example.test/ | appendChild(',
            "JS_Automation_Check_Conditional_Loader",
        ),
        (
            b"// inert pattern fixture: const _0x112fa8=_0x180f;(function(_0x13c8b9",
            "MAL_JS_NPM_SupplyChain_Attack_Sep25",
        ),
    ],
)
def test_bundled_rules_match_inert_text_fixtures(fixture, rule):
    scan = yd.scan_yara(fixture)
    assert scan["status"] == "ok"
    match = rules(scan)[rule]
    assert match["classification"] == (
        "signature" if rule.startswith("MAL_") else "heuristic"
    )
    assert match["confidence"] in {"low", "medium"}
    assert match["category"] and match["author"] and match["version"] == "2.0"
    if rule.startswith("MAL_"):
        assert match["author"] == "Florian Roth"
        assert match["license"] == "DRL 1.1"
        assert "signature-base" in match["reference"]
        assert match["license_url"].endswith("/LICENSE")
    for ev in match["evidence"]:
        assert ev["occurrences"] >= 1
        assert 1 <= len(ev["samples"]) <= yd.OFFSET_SAMPLES
        for sample in ev["samples"]:
            assert 0 <= sample["offset"] < len(fixture)
            assert sample["length"] > 0
            assert sample["offset"] + sample["length"] <= len(fixture)
    assert "matched_data" not in str(scan)
    assert fixture.decode() not in str(scan)
    assert YARAScriptScan.model_validate(scan).ruleset_sha256


@pytest.mark.parametrize(
    "fixture",
    [b"", b"const answer=42;", b"fetch('/fixture');", b'const docs = "eval(";'],
)
def test_no_matches_is_a_successful_scan(fixture):
    scan = yd.scan_yara(fixture)
    assert scan["status"] == "ok"
    assert scan["matches"] == []


def test_utf16_and_offset_evidence_sampling():
    source = ("eval(atob( " * 9).encode("utf-16-le")
    scan = yd.scan_yara(source)
    evidence = {
        entry["pattern"]: entry
        for entry in rules(scan)["JS_Dynamic_Code_Decoding"]["evidence"]
    }
    assert evidence["$exec_eval"]["occurrences"] == 9
    assert len(evidence["$exec_eval"]["samples"]) == yd.OFFSET_SAMPLES
    assert evidence["$exec_eval"]["samples"][0] == {"offset": 0, "length": 20}
    assert scan["evidence_limited"]


def test_scan_limits_and_engine_failure():
    assert yd.scan_yara(b"test", deadline=monotonic() - 1)["status"] == "unavailable"
    with patch.object(yd, "MAX_SCRIPT_BYTES", 1):
        assert yd.scan_yara(b"xx")["status"] == "unavailable"
    with patch.object(
        yd, "worker_ruleset", side_effect=yd.RulesetError("Rules unavailable")
    ):
        scan = yd.scan_yara(b"test")
        assert scan["status"] == "unavailable"
        assert scan["matches"] == []
    with patch.object(
        yara_x, "Scanner", side_effect=yara_x.TimeoutError("test timeout")
    ):
        assert yd.scan_yara(b"test")["reason"] == "YARA scan timed out"


@pytest.mark.parametrize(
    "source",
    [
        "not a valid rule",
        'include "fixture.yar"\n rule example { condition: true }',
        'import "math"\n rule example { condition: math.entropy(0, filesize) > 0.0 }',
    ],
)
def test_invalid_includes_and_module_imports_are_rejected(source):
    with pytest.raises(yd.RulesetError):
        yd.compile_bundle("test:" + source, (("fixture", source),))


def test_rule_fingerprint_changes_and_invalidates_cache(tmp_path):
    file = tmp_path / "fixture.yar"
    file.write_text('rule sample { strings: $test = "fixture" condition: $test }')
    with (
        patch.object(yd, "RULES_DIR", tmp_path),
        patch.object(
            si, "CACHE", si.TTLCache(ttl=60, max_entries=4, cacheable=lambda r: True)
        ),
    ):
        first = yd.rule_bundle_cache_key()
        with patch.object(si, "run_worker", return_value={"status": "ok"}) as worker:
            assert si.get_script_inventory("example.com")["cached"] is False
            assert si.get_script_inventory("example.com")["cached"] is True
            file.write_text(
                'rule sample { strings: $test = "fixture2" condition: $test }'
            )
            assert yd.rule_bundle_cache_key() != first
            assert si.get_script_inventory("example.com")["cached"] is False
            assert worker.call_count == 2


def test_namespace_collision_and_symlink_rejected(tmp_path):
    (tmp_path / "fixture.yar").write_text("rule a { condition: true }")
    (tmp_path / "fixture.yara").write_text("rule b { condition: true }")
    with patch.object(yd, "RULES_DIR", tmp_path):
        with pytest.raises(yd.RulesetError):
            yd.read_rule_bundle()
        (tmp_path / "fixture.yara").unlink()
        (tmp_path / "other.yar").symlink_to(tmp_path / "fixture.yar")
        with pytest.raises(yd.RulesetError):
            yd.read_rule_bundle()


def test_unique_summary_and_ruleset_catalog():
    scan = yd.scan_yara(b'const refs = ["eval(atob("];')
    summary = yd.summarize_yara(
        [
            {"sha256": "same", "yara": scan},
            {"sha256": "same", "yara": scan},
            {"yara": None},
        ],
        3,
        True,
    )
    assert summary["status"] == "partial"
    assert summary["scanned_scripts"] == 1
    assert summary["rule_matches"] == 1
    assert summary["distinct_rules_matched"] == 1
    assert summary["scripts_with_matches"] == 1
    parsed = YARASummary.model_validate(summary)
    assert parsed.ruleset.rules_loaded == 22
    assert sum(rule.classification == "signature" for rule in parsed.ruleset.rules) == 1
    assert (
        sum(rule.classification == "heuristic" for rule in parsed.ruleset.rules) == 21
    )
    assert parsed.ruleset.ruleset_sha256 == scan["ruleset_sha256"]
    assert yd.summarize_yara([], 0, False)["status"] == "no_data"
    assert yd.summarize_yara([], 1, True)["status"] == "unavailable"


def test_yara_independent_from_ast_and_deduplicated():
    body = b"const = ; // eval(atob("
    cache = {}
    with patch.object(si, "scan_yara", wraps=yd.scan_yara) as scanner:
        first = si.metadata(body, "inline_utf8", cache=cache)
        second = si.metadata(body, "response_bytes", cache=cache)
    assert scanner.call_count == 1
    assert first["ast"]["status"] == "partial"
    assert first["yara"]["status"] == "ok"
    assert first["yara"] == second["yara"]
    assert "JS_Dynamic_Code_Decoding" in rules(first["yara"])


def test_evidence_budget_does_not_change_rule_evaluation():
    with patch.object(yd, "MAX_OFFSET_SAMPLES_PER_SCRIPT", 1):
        result = yd.scan_yara(b"// eval(atob( | Function(atob(")
    match = rules(result)["JS_Dynamic_Code_Decoding"]
    assert len(match["evidence"]) == 2
    assert sum(len(ev["samples"]) for ev in match["evidence"]) == 1
    assert sum(ev["occurrences"] for ev in match["evidence"]) == 2
    assert result["evidence_limited"]
    assert result["status"] == "ok"


def test_broken_worker_ruleset_is_not_recompiled_for_each_script():
    yd.worker_ruleset_outcome.cache_clear()
    try:
        with patch.object(
            yd, "read_rule_bundle", side_effect=yd.RulesetError("Broken rule set")
        ) as read:
            assert yd.scan_yara(b"test")["status"] == "unavailable"
            assert yd.scan_yara(b"other")["status"] == "unavailable"
            assert read.call_count == 1
    finally:
        yd.worker_ruleset_outcome.cache_clear()


@pytest.mark.parametrize(
    "source",
    [
        b"// eval( | atob( | no immediate nested decoder",
        b'// legitimate form | input[type=password] | addEventListener("submit" | preventDefault( | field.value | fetch("/login"',
        b'// ordinary analytics | sendBeacon("https://example.test/" | navigator.webdriver',
        b'// cookie access alone | document.cookie | fetch("https://example.test/"',
        b'// payment library field names | cardnumber | cvv | fetch("https://example.test/"',
        b"// wallet request and legitimate fetch | ethereum.request( | eth_sendTransaction | window.fetch",
        b'// normal clipboard read and relative endpoint | navigator.clipboard.readText( | JSON.stringify( | fetch("/fixture/"',
        b"// npm marker near miss | const _0x112fa8=_0x180f;(function(_0x13c8ba",
    ],
)
def test_benign_near_miss_patterns(source):
    scan = yd.scan_yara(source)
    assert scan["status"] == "ok"
    assert not scan["matches"]


def test_distant_bundle_references_do_not_trigger_form_rule():
    source = b'// input[type=password] field.value preventDefault( fetch("https://example.test/"'
    source += b" " * 9000 + b'addEventListener("submit"'
    scan = yd.scan_yara(source)
    assert scan["status"] == "ok"
    assert "JS_Form_Input_Network" not in rules(scan)


def test_max_size_repeated_anchors_complete_without_unbounded_rule_loop():
    # This is inert text, not a functional JavaScript script.
    marker = b'// addEventListener("submit" '
    source = (marker * (yd.MAX_SCRIPT_BYTES // len(marker)))[: yd.MAX_SCRIPT_BYTES]
    scan = yd.scan_yara(source)
    assert scan["status"] == "ok"
    assert not scan["matches"]


def test_signature_provenance_is_retained_in_catalog_and_threat_findings():
    from services.threat_hunting.threat_findings import findings_for

    source = b"// const _0x112fa8=_0x180f;(function(_0x13c8b9"
    scan = yd.scan_yara(source)
    matched = rules(scan)["MAL_JS_NPM_SupplyChain_Attack_Sep25"]
    catalog = next(
        rule
        for rule in yd.worker_ruleset()[1]["rules"]
        if rule["rule"] == matched["rule"]
    )
    assert catalog["author"] == matched["author"] == "Florian Roth"
    finding = findings_for({"yara": scan}, {"yara": "ok"})[0]
    assert finding["rule_author"] == catalog["author"]
    assert finding["rule_reference"] == catalog["reference"]
    assert finding["rule_license"] == catalog["license"]
    assert finding["rule_license_url"] == catalog["license_url"]
