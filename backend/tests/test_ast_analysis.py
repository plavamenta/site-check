from time import monotonic
from unittest.mock import patch

import pytest

from schemas.script_inventory import ASTScriptScan, ASTSummary
from services.threat_hunting import ast_analysis as ast
from services.threat_hunting import script_inventory as si


def observations(scan):
    return {row["id"]: row for row in scan["observations"]}


def test_structural_metrics_match_tree():
    source = b'const f = (x) => { if (x) return "text"; for (let i=0;i<3;i++) f(i); }; new Date();'
    report = ast.scan_ast(source)
    assert report["status"] == "ok"
    assert report["metrics"]["functions"] == 1
    assert report["metrics"]["calls"] == 1
    assert report["metrics"]["constructors"] == 1
    assert report["metrics"]["loops"] == 1
    assert report["metrics"]["branches"] == 1
    assert report["metrics"]["strings"] == 1
    assert report["metrics"]["named_nodes"] == sum(report["node_types"].values())
    from tree_sitter import Parser

    tree = Parser(ast.javascript_language()).parse(source)

    def count(node):
        return 1 + sum(count(child) for child in node.children)

    assert report["metrics"]["nodes"] == count(tree.root_node)
    assert ASTScriptScan.model_validate(report).status == "ok"


def test_api_observations_are_from_syntax_not_comments_or_strings():
    scan = ast.scan_ast(b"""// eval("comment"); fetch("comment");
const text = "eval('not runtime code')";
window["eval"]("fixture");
window?.fetch("/fixture");
new globalThis.WebSocket("wss://example.test");
window[evalName]("fixture");
setTimeout(() => {}, 100);
setTimeout(/* comment */ "fixture", 100);
el.innerHTML = "fixture";
document.cookie = "fixture";
const cookie = document.cookie;
String.fromCharCode(65);
import("./fixture.js");""")
    assert scan["status"] == "ok"
    found = observations(scan)
    assert set(found) == {
        "eval",
        "fetch",
        "websocket",
        "string_timeout",
        "inner_html",
        "document_cookie",
        "from_char_code",
        "dynamic_import",
    }
    assert found["eval"]["first_line"] == 3 and found["eval"]["occurrences"] == 1
    assert found["document_cookie"]["occurrences"] == 2
    assert found["string_timeout"]["occurrences"] == 1
    assert "fixture" not in str(scan)
    assert "example.test" not in str(scan)


def test_syntax_recovery_is_partial():
    scan = ast.scan_ast(b'const = ;\nfetch("/");')
    assert scan["status"] == "partial"
    assert scan["has_parse_errors"]
    assert scan["metrics"]["error_nodes"] + scan["metrics"]["missing_nodes"] > 0


def test_node_limit_and_deadline_report_incomplete():
    with patch.object(ast, "AST_MAX_NODES", 4):
        scan = ast.scan_ast(b"const x = 1; const y = 2;")
        assert scan["status"] == "partial" and scan["limited"]
        assert scan["metrics"]["nodes"] == 4
    assert (
        ast.scan_ast(b"const x=1;", deadline=monotonic() - 1)["status"] == "unavailable"
    )


def test_invalid_encoding_missing_parser_and_size_limit():
    assert ast.scan_ast(b"\xff")["metrics"] is None
    assert ast.scan_ast('fetch("/");'.encode("utf-16"))["status"] == "ok"
    with patch.object(ast, "javascript_language", side_effect=ImportError):
        assert ast.scan_ast(b"x")["status"] == "unavailable"
    with patch.object(ast, "AST_MAX_BYTES", 1):
        assert ast.scan_ast(b"xx")["status"] == "unavailable"


def test_duplicate_metadata_scanned_once_and_summary_unique():
    cache = {}
    with patch.object(si, "scan_ast", wraps=ast.scan_ast) as scan:
        first = si.metadata(b'fetch("/");', "inline_utf8", cache=cache)
        second = si.metadata(b'fetch("/");', "response_bytes", cache=cache)
        assert scan.call_count == 1
    assert first["sha256"] == second["sha256"]
    assert first["hash_basis"] != second["hash_basis"]
    summary = ast.summarize_ast([first, second, {"ast": None}], 3, True)
    assert summary["status"] == "partial"
    assert summary["parsed_scripts"] == 1
    assert summary["pattern_occurrences"] == 1
    assert ASTSummary.model_validate(summary).complete_scripts == 1


@pytest.mark.parametrize(
    ("discovered", "incomplete", "expected"),
    [(0, False, "no_data"), (0, True, "unavailable"), (2, True, "unavailable")],
)
def test_absent_content_summary(discovered, incomplete, expected):
    assert ast.summarize_ast([], discovered, incomplete)["status"] == expected
