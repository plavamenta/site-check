from unittest.mock import patch

import pytest

from schemas.api import APIResponse
from schemas.script_inventory import ScriptInventoryData
from services.common.api_result import response
from services.threat_hunting import local_network as local
from services.threat_hunting import script_inventory as inventory

HOST = "example.com"
PAGE = "https://example.com/"


@pytest.mark.parametrize(
    ("value", "category"),
    [
        ("10.0.0.1", "private_ipv4"),
        ("172.16.0.1", "private_ipv4"),
        ("192.168.1.1", "private_ipv4"),
        ("127.0.0.2", "loopback"),
        ("::1", "loopback"),
        ("::ffff:127.0.0.1", "loopback"),
        ("169.254.1.1", "link_local"),
        ("fe80::1", "link_local"),
        ("fd00::1", "private_ipv6"),
        ("100.64.1.2", "shared_ipv4"),
        ("0.0.0.0", "unspecified"),
        ("::", "unspecified"),
        ("localhost", "local_hostname"),
        ("printer.LOCAL.", "local_hostname"),
        ("service.localhost", "local_hostname"),
    ],
)
def test_explicit_local_host_categories(value, category):
    assert local.classify_local_host(value)[1] == category


@pytest.mark.parametrize(
    "value",
    [
        "8.8.8.8",
        "172.32.0.1",
        "192.0.2.1",
        "198.51.100.1",
        "203.0.113.0",
        "2001:db8::1",
        "localhost.example.com",
        "public.example.com",
        "not-localhost",
        "local",
        "-invalid.local",
        "127.0.0.1%fake",
    ],
)
def test_public_or_documentation_addresses_are_not_local_findings(value):
    assert local.classify_local_host(value) is None


def test_urls_literal_hosts_and_evidence_are_inert_and_redacted():
    source = b"""
        const host = "localhost";
        const endpoint = "https://user:password@192.168.1.1:8443/private/path?token=secret#fragment";
        const ws = "wss://[fd00::1]:443/resource";
        const relative = "//printer.local:80/api";
        const repeated = "http://127.0.0.1:8080/";
        const again = "http://127.0.0.1:8080/other";
        const bare = "10.0.0.2:9000";
        const ipv6 = "[::1]:4000";
    """
    with (
        patch("socket.getaddrinfo", side_effect=AssertionError("No DNS")),
        patch("socket.create_connection", side_effect=AssertionError("No connections")),
    ):
        result = local.scan_local_network(source)
    refs = result["references"]
    assert len(refs) == 7
    assert refs[0] == {
        "host": "localhost",
        "category": "local_hostname",
        "scheme": None,
        "port": None,
        "kind": "literal",
        "first_line": 2,
        "occurrences": 1,
    }
    assert refs[1]["host"] == "192.168.1.1" and refs[1]["port"] == 8443
    assert refs[2]["scheme"] == "wss"
    assert refs[3]["kind"] == "url" and refs[3]["scheme"] is None
    assert refs[4]["occurrences"] == 2 and refs[4]["first_line"] == 6
    assert refs[5]["host"] == "10.0.0.2" and refs[5]["port"] == 9000
    assert refs[6]["host"] == "::1" and refs[6]["port"] == 4000
    for sensitive in (
        "password",
        "private/path",
        "secret",
        "fragment",
        "/other",
        "https://",
    ):
        assert sensitive not in str(result)


def test_no_matches_from_public_urls_versions_or_substrings():
    source = b"""
       const a = "https://example.com/192.168.1.1";
       const b = "https://localhost.example.com";
       const c = "release-192.168.1.1";
       const d = "https://example.com/?value=http://127.0.0.1";
       const e = "127.0.0.1.example.com";
       const f = "192.0.2.1";
    """
    assert local.scan_local_network(source) == {"references": [], "limited": False}


def test_scope_identifier_not_exposed_and_encoding_errors_limited():
    result = local.scan_local_network(
        b'const endpoint = "http://[fe80::1%25interface]:80/";'
    )
    assert result["references"][0]["host"] == "fe80::1"
    assert "interface" not in str(result)
    assert local.scan_local_network(b'\xff "localhost"')["limited"]
    assert (
        local.scan_local_network('"localhost"'.encode("utf-16"))["references"][0][
            "host"
        ]
        == "localhost"
    )


def test_reference_limit_is_explicit_and_existing_rows_keep_counts():
    with patch.object(local, "MAX_FINDINGS_PER_SCRIPT", 2):
        result = local.scan_local_network(
            b'"localhost"; "10.0.0.1"; "10.0.0.2"; "localhost"'
        )
    assert result["limited"]
    assert len(result["references"]) == 2
    assert result["references"][0]["occurrences"] == 2


def collect(html, resource=None, truncated=False):
    calls = []

    def fetch(host, url, *args):
        calls.append(url)
        if url == PAGE:
            return 200, html, False, None
        assert url == PAGE + "app.js"
        return 200, resource, truncated, None

    with (
        patch.object(inventory, "load_robots_policy", return_value=None),
        patch.object(inventory, "fetch_document", side_effect=fetch),
    ):
        report = inventory.collect_page(HOST, PAGE)
    return report, calls


def test_collected_script_content_scanned_without_following_local_endpoints():
    html = b'<script>const target = "http://localhost:8080";</script><script src="/app.js"></script><script src="/app.js"></script>'
    report, calls = collect(html, b'const target = "ws://192.168.1.1:9000";')
    assert calls == [PAGE, PAGE + "app.js"]
    assert report["local_network"] == {
        "status": "ok",
        "analyzed_scripts": 2,
        "scripts_with_references": 2,
        "distinct_hosts": 2,
        "reference_rows": 2,
        "limited": False,
    }
    assert report["scripts"][0]["local_network"]["references"][0]["host"] == "localhost"
    assert report["scripts"][1]["occurrences"] == 2
    assert "const target" not in str(report)
    envelope = response(PAGE, inventory.SOURCE, report, report["status"])
    typed = APIResponse[ScriptInventoryData].model_validate(envelope)
    assert typed.data.local_network.distinct_hosts == 2


def test_partial_script_not_scanned_and_absence_not_confirmed():
    report, _ = collect(
        b'<script src="/app.js"></script>', b'"localhost"', truncated=True
    )
    assert report["local_network"]["status"] == "partial"
    assert report["local_network"]["analyzed_scripts"] == 0
    assert report["scripts"][0]["local_network"] is None


def test_skipped_cross_origin_script_keeps_coverage_partial():
    report, calls = collect(
        b'<script src="https://cdn.example.org/app.js"></script><script>let a = 1;</script>'
    )
    assert calls == [PAGE]
    assert report["local_network"]["status"] == "partial"
    assert report["local_network"]["analyzed_scripts"] == 1


def test_complete_no_matches_is_no_data_not_malware_clearance():
    report, calls = collect(b"<script>let a = 1;</script>")
    assert calls == [PAGE]
    assert report["status"] == "ok"
    assert report["local_network"]["status"] == "no_data"
    assert report["local_network"]["analyzed_scripts"] == 1
    assert report["local_network"]["distinct_hosts"] == 0
