import base64
from unittest.mock import patch

import pytest

from schemas.script_inventory import ObfuscationScriptScan, ObfuscationSummary
from services.threat_hunting import ast_analysis as ast
from services.threat_hunting import obfuscation as obf
from services.threat_hunting import script_inventory as si


def scan(source):
    return ast.scan_ast(source)["obfuscation"]


def indicators(result):
    return {item["id"]: item for item in result["indicators"]}


def test_entropy_known_values_and_normalized_source():
    assert obf.entropy(b"") == 0
    assert obf.entropy(b"AAAA") == 0
    assert obf.entropy(b"ABAB") == 1
    assert obf.entropy(bytes(range(256))) == 8
    source = 'const text = "ñ";'
    result = scan(source.encode("utf-16"))
    assert result["status"] == "ok"
    assert result["metrics"]["source_bytes"] == len(source.encode())
    assert result["metrics"]["source_entropy"] == round(obf.entropy(source.encode()), 4)
    assert ObfuscationScriptScan.model_validate(result).schema_version == 1


def test_literal_shapes_entropy_and_size_without_returning_contents():
    encoded = base64.b64encode(bytes(range(192)))
    hex_text = bytes(range(32)).hex().encode()
    result = scan(
        b'const encoded = "'
        + encoded
        + b'";\nconst hex = "'
        + hex_text
        + b'";\nconst long = "'
        + b"Z" * 300
        + b'";'
    )
    metrics = result["metrics"]
    assert result["status"] == "ok"
    assert metrics["quoted_strings"] == 3
    assert metrics["base64_like_strings"] == 1
    assert metrics["hex_like_strings"] == 1
    assert metrics["high_entropy_strings"] == 1
    assert metrics["long_strings"] == 2
    assert metrics["max_string_bytes"] == 300
    found = indicators(result)
    assert found["hex_like"]["first_line"] == 2
    assert found["long_string"]["occurrences"] == 2
    assert encoded.decode() not in str(result)
    assert hex_text.decode() not in str(result)
    assert "Z" * 300 not in str(result)


@pytest.mark.parametrize(
    "data",
    [b"ABC" * 22, b"ABcd1234" * 8 + b"!", b"ABcd1234" * 8 + b"=", b"ABcd1234+_" * 8],
)
def test_base64_shape_rejects_non_candidates(data):
    assert not obf.base64_like(data)


def test_comments_and_escaped_backslashes_not_misclassified():
    source = rb"""// eval("fixture"); atob("fixture"); \x41\x42\x43\x44\x45\x46\x47\x48
const code = "eval('fixture'); atob('fixture');";
const slash = "\\x41";
const message = "hello";
"""
    result = scan(source)
    metrics = result["metrics"]
    assert result["status"] == "ok"
    assert metrics["dynamic_code_calls"] == metrics["decoding_calls"] == 0
    assert metrics["hex_escapes"] == metrics["unicode_escapes"] == 0
    assert result["indicators"] == []


def test_ast_escape_concat_computed_and_cooccurrence():
    result = scan(rb"""const value = "\x41\x42\x43\x44\u0045\u0046\u0047\u0048";
const key = "name";
const combined = "a" + "b";
const result = obj[key];
eval("fixture");
atob("fixture");""")
    m = result["metrics"]
    assert m["hex_escapes"] == 4 and m["unicode_escapes"] == 4
    assert m["computed_property_accesses"] == 1
    assert m["literal_concat_expressions"] == 1
    assert m["dynamic_code_calls"] == m["decoding_calls"] == 1
    found = indicators(result)
    assert found["escape_density"]["occurrences"] == 8
    assert found["dynamic_and_decoding"]["first_line"] == 5


def test_minification_characteristics_are_not_malware_verdicts():
    result = scan(b"function f(a,b){" + b"a=b+a;" * 400 + b"return a;}")
    assert result["status"] == "ok"
    assert result["metrics"]["short_identifier_ratio"] >= 0.7
    assert result["metrics"]["long_lines"] == 1
    assert set(indicators(result)) == {"long_line", "short_identifier_density"}
    assert "verdict" not in result and "severity" not in result


def test_null_entropy_and_ratio_without_qualifying_nodes():
    result = scan(b"// no code")
    assert result["metrics"]["max_literal_entropy"] is None
    assert result["metrics"]["short_identifier_ratio"] is None
    assert result["indicators"] == []


def test_parse_limits_and_encoding_do_not_fabricate_complete_features():
    with patch.object(ast, "AST_MAX_NODES", 4):
        assert scan(b'const abc = "hello"; const def = "world";')["status"] == "partial"
    result = scan(b"\xff")
    assert result["status"] == "unavailable" and result["metrics"] is None
    result = scan(b"const = ;")
    assert result["status"] == "partial"


def test_unique_content_scan_summary_and_missing_content():
    cache = {}
    with patch.object(si, "scan_ast", wraps=ast.scan_ast) as parse:
        first = si.metadata(
            b'const string = "' + b"X" * 300 + b'";', "inline_utf8", cache=cache
        )
        second = si.metadata(
            b'const string = "' + b"X" * 300 + b'";', "response_bytes", cache=cache
        )
    assert parse.call_count == 1
    assert first["obfuscation"] == second["obfuscation"]
    assert "obfuscation" not in first["ast"]
    summary = obf.summarize_obfuscation([first, second, {"obfuscation": None}], 3, True)
    assert summary["status"] == "partial"
    assert summary["analyzed_scripts"] == 1
    assert summary["scripts_with_indicators"] == 1
    assert summary["distinct_indicators"] == 1
    assert ObfuscationSummary.model_validate(summary).schema_version == 1
    assert obf.summarize_obfuscation([], 0, False)["status"] == "no_data"
    assert obf.summarize_obfuscation([], 3, True)["status"] == "unavailable"
