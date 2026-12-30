"""IOC reputation only contacts a user-selected fixed provider (all mocked)."""

from unittest.mock import Mock

import pytest
from test_api_contract import request
from test_script_inventory import run

from routers import threat_hunting
from services.common.ttl_cache import TTLCache
from services.reputation import virustotal_reputation as vt
from services.reputation.cache import create_reputation_cache
from services.threat_hunting import ioc_extraction as extraction
from services.threat_hunting import ioc_reputation as ir

URL = "/api/threat-hunting/ioc-reputation/example.com"
TIME = "2026-12-01T12:00:00+00:00"


@pytest.fixture
def provider(monkeypatch):
    monkeypatch.setenv("VIRUSTOTAL_API_KEY", "test-key")
    monkeypatch.setattr(vt, "_cache", create_reputation_cache())
    get = Mock()
    monkeypatch.setattr(vt.provider_http, "get", get)
    return get


@pytest.fixture
def snapshot(monkeypatch):
    monkeypatch.setattr(
        ir,
        "_snapshots",
        TTLCache(ttl=1200, max_entries=64, cacheable=bool, mark_cached=False),
    )
    source = (
        b'''const url = "https://cdn.example.com/app.js";
    const sensitive = "https://cdn.example.com/api?secret=hidden";
    const local = "http://192.168.1.1/";
    const ipv4 = "8.8.8.8";
    const v6 = "2001:4860:4860::8888";
    const ws = "wss://example.com/socket";
    const rel = "//example.com/app.js";
    const hash = {sha256: "'''
        + b"a" * 64
        + b""""};"""
    )
    return ir.create_snapshot("example.com", extraction.scan_iocs(source))


def candidate(snapshot, value):
    return next(item for item in snapshot["candidates"] if item["value"] == value)


def body(snapshot, item, provider="VirusTotal", **extra):
    return {
        "snapshot_id": snapshot["snapshot_id"],
        "indicator_id": item["indicator_id"],
        "provider": provider,
        "consent": True,
        **extra,
    }


def test_matrix_and_refusal_no_network(snapshot, provider):
    assert candidate(snapshot, "cdn[.]example[.]com")["providers"] == [
        "VirusTotal",
        "ThreatFox",
        "URLhaus",
    ]
    assert candidate(snapshot, "8[.]8[.]8[.]8")["providers"] == [
        "VirusTotal",
        "AbuseIPDB",
        "ThreatFox",
    ]
    assert candidate(snapshot, "2001[:]4860[:]4860[:][:]8888")["providers"] == [
        "VirusTotal",
        "AbuseIPDB",
        "ThreatFox",
    ]
    assert candidate(snapshot, "hxxps://cdn[.]example[.]com/app.js")["providers"] == [
        "VirusTotal"
    ]
    assert candidate(snapshot, "a" * 64)["providers"] == ["VirusTotal"]
    for item in snapshot["candidates"]:
        if not item["providers"]:
            assert item["reason"]
            assert request(URL, method="POST", body=body(snapshot, item))[0] == 400
    assert not provider.called
    assert "secret=hidden" not in str(snapshot)


@pytest.mark.parametrize(
    "source",
    [
        "http://localhost/",
        "http://device.local/",
        "https://x.test/",
        "http://[::1]/",
        "http://10.0.0.1/",
        "http://100.64.0.1/",
        "http://[::ffff:8.8.8.8]/",
        "http://[2001:db8::1]/",
        "https://unknown.invalid/",
        "http://example.com/token/private",
        "http://user:secret@example.com/path",
        "https://example.com/#fragment",
        "https://example.com:443/?",
        "https://example.com/file%20name",
    ],
)
def test_reject_ineligible_url(source):
    item = extraction.parse_url(source)[0][0]
    assert ir.eligible_target(item)[0] is None


def test_ipv6_url_roundtrip_and_path_preserved():
    item = extraction.parse_url("https://[2001:4860:4860::8888]:8443/lib.js")[0][0]
    assert ir.eligible_target(item) == (
        "url",
        "https://[2001:4860:4860::8888]:8443/lib.js",
        None,
    )


@pytest.mark.parametrize(
    "changes,status",
    [
        ({"consent": False}, 422),
        ({"consent": 1}, 422),
        ({"consent": "true"}, 422),
        ({"target": "example.org"}, 422),
        ({"provider": "AbuseIPDB"}, 400),
        ({"indicator_id": "f" * 64}, 400),
        ({"snapshot_id": "0" * 32}, 409),
    ],
)
def test_invalid_requests_do_not_call_provider(snapshot, provider, changes, status):
    item = candidate(snapshot, "cdn[.]example[.]com")
    assert (
        request(URL, method="POST", body=body(snapshot, item, **{}) | changes)[0]
        == status
    )
    assert not provider.called


def test_other_hostname_and_expired_snapshot(snapshot, provider, monkeypatch):
    item = candidate(snapshot, "8[.]8[.]8[.]8")
    assert (
        request(
            URL.replace("example.com", "example.org"),
            method="POST",
            body=body(snapshot, item),
        )[0]
        == 409
    )
    monkeypatch.setattr(
        ir,
        "_snapshots",
        TTLCache(ttl=1200, max_entries=64, cacheable=bool, mark_cached=False),
    )
    assert request(URL, method="POST", body=body(snapshot, item))[0] == 409
    assert not provider.called


@pytest.mark.parametrize(
    "value,resource",
    [
        ("cdn[.]example[.]com", "domains/cdn.example.com"),
        ("8[.]8[.]8[.]8", "ip_addresses/8.8.8.8"),
        ("2001[:]4860[:]4860[:][:]8888", "ip_addresses/2001%3A4860%3A4860%3A%3A8888"),
        ("a" * 64, "files/" + "a" * 64),
        (
            "hxxps://cdn[.]example[.]com/app.js",
            "urls/aHR0cHM6Ly9jZG4uZXhhbXBsZS5jb20vYXBwLmpz",
        ),
    ],
)
def test_vt_get_report_only_cache_and_compact_evidence(
    snapshot, provider, value, resource
):
    provider.return_value = Mock(
        status_code=200,
        json=Mock(
            return_value={
                "data": {
                    "attributes": {
                        "last_analysis_stats": {
                            "malicious": 2,
                            "undetected": 61,
                            "harmless": 1,
                        },
                        "last_analysis_date": 1764590400,
                        "last_final_url": "https://example.com/?secret=private",
                        "last_analysis_results": {},
                    }
                }
            }
        ),
    )
    payload = body(snapshot, candidate(snapshot, value))
    http, report = request(URL, method="POST", body=payload)
    assert http == 200 and report["status"] == "ok" and report["cached"] is False
    assert report["target"] == value and report["data"]["metrics"]["malicious"] == 2
    assert report["data"]["event_at"] != report["checked_at"]
    assert "secret" not in str(report)
    assert provider.call_args.args[0] == "https://www.virustotal.com/api/v3/" + resource
    assert provider.call_args.kwargs["allow_redirects"] is False
    assert request(URL, method="POST", body=payload)[1]["cached"] is True
    assert (
        request(URL, method="POST", body=payload | {"refresh": True})[1]["cached"]
        is False
    )
    assert provider.call_count == 2


@pytest.mark.parametrize(
    "http_status,result",
    [(404, "no_data"), (403, "blocked"), (429, "rate_limited"), (503, "unavailable")],
)
def test_vt_provider_errors_are_not_zero_detections(
    snapshot, provider, http_status, result
):
    provider.return_value = Mock(status_code=http_status)
    _, report = request(
        URL, method="POST", body=body(snapshot, candidate(snapshot, "a" * 64))
    )
    assert report["status"] == result
    assert report["data"]["metrics"] == {}
    assert report["data"]["event_at"] is None


@pytest.mark.parametrize(
    "name,value,service,arguments,legacy,metric,event",
    [
        (
            "ThreatFox",
            "8[.]8[.]8[.]8",
            "get_threatfox_reputation",
            ("8.8.8.8", "ip"),
            {"status": "ok", "returned_count": 2, "iocs": [{"last_seen": TIME}]},
            "returned_count",
            "Latest listed IOC seen",
        ),
        (
            "URLhaus",
            "cdn[.]example[.]com",
            "get_urlhaus_reputation",
            ("cdn.example.com",),
            {
                "status": "ok",
                "url_count": 3,
                "urls": [
                    {
                        "url": "https://secret.example.com/?data=never-return",
                        "date_added": TIME,
                    }
                ],
            },
            "url_count",
            "Latest listed URL added",
        ),
        (
            "AbuseIPDB",
            "8[.]8[.]8[.]8",
            "get_abuseipdb_reputation",
            ("8.8.8.8",),
            {"status": "ok", "abuse_confidence_score": 50, "last_reported_at": TIME},
            "abuse_confidence_score",
            "Last report",
        ),
    ],
)
def test_selected_provider_only(
    snapshot,
    monkeypatch,
    provider,
    name,
    value,
    service,
    arguments,
    legacy,
    metric,
    event,
):
    call = Mock(
        return_value={
            **legacy,
            "checked_at": "2026-12-02T00:00:00+00:00",
            "cached": True,
        }
    )
    monkeypatch.setattr(ir, service, call)
    _, report = request(
        URL, method="POST", body=body(snapshot, candidate(snapshot, value), name)
    )
    assert report["status"] == "ok" and report["cached"] is True
    assert metric in report["data"]["metrics"]
    assert report["data"]["event_label"] == event and report["data"][
        "event_at"
    ].startswith("2026-12-01")
    assert "never-return" not in str(report)
    call.assert_called_once_with(*arguments, refresh=False)
    assert not provider.called


def test_collection_snapshot_without_reputation_requests(monkeypatch, provider):
    report, _ = run(b'<script>const service = "https://example.org/api";</script>')
    monkeypatch.setattr(
        threat_hunting, "get_script_inventory", Mock(return_value=report)
    )
    path = "/api/threat-hunting/scripts/example.com?path=/products/"
    http, first = request(path)
    assert http == 200
    http, second = request(path)
    assert http == 200
    a, b = first["data"]["ioc_reputation"], second["data"]["ioc_reputation"]
    assert a["snapshot_id"] != b["snapshot_id"]
    assert a["candidates"] == b["candidates"]
    assert "ioc_reputation" not in report
    assert not provider.called


def test_complete_script_hash_candidates_deduplicate_and_preserve_origin():
    digest = "b" * 64
    scan = extraction.scan_iocs(('const h = {sha256: "' + digest + '"};').encode())
    snapshot = ir.create_snapshot(
        "example.com",
        scan,
        [
            {"sha256": digest, "hash_basis": "response_bytes", "status": "collected"},
            {"sha256": digest, "hash_basis": "inline_utf8", "status": "collected"},
            {"sha256": "c" * 64, "hash_basis": "response_bytes", "status": "truncated"},
            {"sha256": "d" * 64, "hash_basis": "response_bytes", "status": "collected"},
        ],
    )
    assert candidate(snapshot, digest)["origin"] == "both"
    assert candidate(snapshot, digest)["hash_bases"] == [
        "response_bytes",
        "inline_utf8",
    ]
    assert candidate(snapshot, "d" * 64)["origin"] == "collected_script"
    assert candidate(snapshot, "d" * 64)["providers"] == ["VirusTotal"]
    assert len(snapshot["candidates"]) == 2
