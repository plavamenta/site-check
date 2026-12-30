from time import monotonic
from unittest.mock import patch

import pytest

from schemas.script_inventory import IOCScriptScan, IOCSummary
from services.threat_hunting import ioc_extraction as ioc
from services.threat_hunting import script_inventory as si


def by_type_value(scan):
    return {(item["type"], item["value"]): item for item in scan["indicators"]}


def test_domains_urls_websocket_and_public_nonpublic_ip():
    source = b"""const site = "https://Example.COM:8443/lib.min.js";
const ws = "wss://[2001:db8::1]:443/socket";
const pub = "8.8.8.8";
const private = "http://192.168.1.1:8080/";
const hostname = "example.com";
const relative = "//cdn.example.org/script.js";
const note = "index.html";
const invalid = "999.1.2.3";"""
    # The scan is offline; no provider or socket should be used.
    with (
        patch("socket.getaddrinfo", side_effect=AssertionError("unexpected DNS")),
        patch("requests.get", side_effect=AssertionError("unexpected HTTP")),
    ):
        scan = ioc.scan_iocs(source)
    assert scan["status"] == "ok"
    found = by_type_value(scan)
    url = found["url", "hxxps://example[.]com:8443/lib.min.js"]
    assert url["port"] == 8443 and url["first_line"] == 1
    assert url["address_scope"] == "unresolved"
    ws = found["websocket", "wss[:]//[2001[:]db8[:][:]1]:443/socket"]
    assert ws["first_line"] == 2 and ws["scheme"] == "wss"
    assert found["ipv4", "8[.]8[.]8[.]8"]["address_scope"] == "public"
    assert found["ipv4", "192[.]168[.]1[.]1"]["address_scope"] == "non_public"
    assert found["ipv6", "2001[:]db8[:][:]1"]["address_scope"] == "non_public"
    assert found["domain", "example[.]com"]["occurrences"] == 2
    assert set(found["domain", "example[.]com"]["contexts"]) == {
        "url_host",
        "quoted_host",
    }
    assert found["url", "[//]cdn[.]example[.]org/script.js"]["scheme"] is None
    assert ("domain", "index[.]html") not in found
    assert ("ipv4", "999[.]1[.]2[.]3") not in found
    assert IOCScriptScan.model_validate(scan).status == "ok"


def test_redacts_userinfo_query_fragment_and_sensitive_paths_before_output():
    scan = ioc.scan_iocs(b"""const a = "https://alice:privatepass@example.com/users/privateid?token=privatequery#privatefrag";
const b = "https://example.com/api?key=anothersecret";
const c = "https://example.com/token/privatevalue";
const d = "https://example.com/api#otherfragment";
const e = "https://example.com/path%2Fsecret";""")
    found = by_type_value(scan)
    assert found["url", "hxxps://example[.]com/"]["redacted"]
    assert found["url", "hxxps://example[.]com/"]["occurrences"] == 3
    assert found["url", "hxxps://example[.]com/api"]["occurrences"] == 2
    assert found["url", "hxxps://example[.]com/api"]["redacted"]
    for secret in (
        "alice",
        "privatepass",
        "privateid",
        "privatequery",
        "privatefrag",
        "anothersecret",
        "privatevalue",
        "otherfragment",
        "%2Fsecret",
    ):
        assert secret not in str(scan)


def test_simple_escaped_slashes_and_utf16_bom():
    body = r'const reference = "https:\/\/example.org\/resource.js";'.encode("utf-16")
    scan = ioc.scan_iocs(body)
    assert scan["status"] == "ok"
    assert ("url", "hxxps://example[.]org/resource.js") in by_type_value(scan)


def test_labeled_hash_shapes_only_and_exact_quoted_value():
    md5, sha1, sha256 = "a" * 32, "b" * 40, "C" * 64
    unknown, token = "d" * 64, "e" * 64
    source = f'''const hashes = {{"md5": "{md5}", sha1: "{sha1}", sha256: "{sha256}"}};
const apiToken = "{unknown}";
const bad = {{sha256: "{token}.extension"}};
const wrong = {{sha256: "{md5}"}};'''.encode()
    found = by_type_value(ioc.scan_iocs(source))
    assert set(found) == {("md5", md5), ("sha1", sha1), ("sha256", sha256.lower())}
    assert all(item["contexts"] == ["hash_label"] for item in found.values())
    assert unknown not in str(found) and token not in str(found)


@pytest.mark.parametrize(
    "value",
    [
        "http://999.1.1.1/",
        "https://example.com:99999/",
        "http://[oops]/",
        "http://example.com:0/",
    ],
)
def test_malformed_url_does_not_produce_candidates(value):
    assert ioc.scan_iocs(f'const x = "{value}";'.encode())["indicators"] == []


def test_local_and_special_use_hosts_without_resolving():
    found = by_type_value(
        ioc.scan_iocs(
            b'const a="localhost"; const b="device.local"; const c="example.test"; const d="[::1]";'
        )
    )
    assert found["domain", "localhost"]["address_scope"] == "local"
    assert found["domain", "device[.]local"]["address_scope"] == "local"
    assert found["domain", "example[.]test"]["address_scope"] == "special_use"
    assert found["ipv6", "[:][:]1"]["address_scope"] == "non_public"


def test_deduplicate_by_content_and_keep_cross_script_source_evidence():
    body = b'const url="https://example.com/api";'
    other_body = b'\nconst url="https://example.com/api?x=one";'
    cache = {}
    with patch.object(si, "scan_iocs", wraps=ioc.scan_iocs) as scan:
        first = si.metadata(body, "inline_utf8", cache=cache)
        second = si.metadata(body, "response_bytes", cache=cache)
        third = si.metadata(other_body, "inline_utf8", cache=cache)
    assert scan.call_count == 2
    summary = ioc.summarize_iocs(
        [first, second, third],
        {"discovered": 3, "unique_contents": 2, "not_collected": 0},
        False,
    )
    assert summary["status"] == "ok"
    assert summary["distinct_indicators"] == 2
    assert summary["scripts_with_indicators"] == 2
    match = by_type_value(summary)["url", "hxxps://example[.]com/api"]
    assert match["script_count"] == match["occurrences"] == 2
    assert match["redacted"]
    assert {item["first_line"] for item in match["evidence"]} == {1, 2}
    assert IOCSummary.model_validate(summary).type_counts["domain"] == 1


def test_scan_limits_and_unavailable_coverage():
    with patch.object(ioc, "MAX_INDICATORS_PER_SCRIPT", 1):
        result = ioc.scan_iocs(b'const x="https://example.com/";')
    assert result["status"] == "partial" and result["limited"]
    assert len(result["indicators"]) == 1
    with patch.object(ioc, "MAX_CANDIDATES", 1):
        assert (
            ioc.scan_iocs(b'const x="abc"; const y="example.com";')["status"]
            == "partial"
        )
    assert ioc.scan_iocs(b"test", deadline=monotonic() - 1)["status"] == "unavailable"
    assert ioc.scan_iocs(b"\xff")["status"] == "unavailable"
    with patch.object(ioc, "MAX_REPORT_INDICATORS", 1):
        result = ioc.summarize_iocs(
            [{"sha256": "a", "ioc": ioc.scan_iocs(b'const x="https://example.com/";')}],
            {"discovered": 1, "unique_contents": 1, "not_collected": 0},
            False,
        )
        assert result["status"] == "partial" and result["limited"]
    assert (
        ioc.summarize_iocs(
            [], {"discovered": 0, "unique_contents": 0, "not_collected": 0}, False
        )["status"]
        == "no_data"
    )
    assert (
        ioc.summarize_iocs(
            [], {"discovered": 1, "unique_contents": 0, "not_collected": 1}, True
        )["status"]
        == "unavailable"
    )
