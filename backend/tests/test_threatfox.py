"""ThreatFox API and cache contract tests (no external requests)."""

from unittest.mock import Mock

import pytest
from test_api_contract import request

from services.reputation import threatfox
from services.reputation.cache import create_reputation_cache

URL = "/api/reputation/threatfox/"
TIME = "2026-12-01 13:00:00 UTC"


def ioc(indicator, kind="domain", identifier="1", **extra):
    return {
        "id": identifier,
        "ioc": indicator,
        "ioc_type": kind,
        "threat_type": "botnet_cc",
        "malware_printable": "Synthetic fixture",
        "confidence_level": 75,
        "first_seen": TIME,
        "last_seen": None,
        "tags": ["fixture"],
        **extra,
    }


def answer(payload=None, status=200):
    return Mock(status_code=status, json=Mock(return_value=payload))


@pytest.fixture
def provider(monkeypatch):
    monkeypatch.setenv("THREATFOX_API_KEY", "test-key")
    monkeypatch.setattr(
        threatfox, "_cache", create_reputation_cache(("ok", "partial", "no_data"))
    )
    fetch = Mock()
    monkeypatch.setattr(threatfox.provider_http, "post", fetch)
    return fetch


def test_exact_domain_search_cache_and_unknown_last_seen(provider):
    provider.return_value = answer(
        {
            "query_status": "ok",
            "data": [
                ioc("EXAMPLE.COM."),
                ioc("example.com", identifier="1"),
                ioc(
                    "https://example.com/path?secret=xyz#fragment",
                    "url",
                    identifier="2",
                ),
            ],
        }
    )
    http, report = request(URL + "example.com")
    assert http == 200 and report["status"] == "ok"
    assert report["data"]["returned_count"] == 2
    assert report["data"]["kind"] == "domain"
    assert report["cached"] is False
    rows = report["data"]["iocs"]
    assert {row["indicator"] for row in rows} == {
        "example[.]com",
        "hxxps://example[.]com/path",
    }
    assert all(row["last_seen"] is None for row in rows)
    assert all(row["first_seen"].startswith("2026-12-01T13:00:00") for row in rows)
    assert provider.call_args.args[0] == threatfox.API_URL
    assert provider.call_args.kwargs["json"] == {
        "query": "search_ioc",
        "search_term": "example.com",
        "exact_match": True,
    }
    assert provider.call_args.kwargs["headers"]["Auth-Key"] == "test-key"
    assert provider.call_args.kwargs["allow_redirects"] is False
    assert request(URL + "example.com")[1]["cached"] is True
    assert request(URL + "example.com?refresh=true")[1]["cached"] is False
    assert provider.call_count == 2


@pytest.mark.parametrize(
    "target,raw,expected",
    [
        ("8.8.8.8", "8.8.8.8:443", "8[.]8[.]8[.]8:443"),
        (
            "2001:4860:4860::8888",
            "[2001:4860:4860:0:0:0:0:8888]:80",
            "[2001:4860:4860::8888]:80",
        ),
    ],
)
def test_ip_port_lookup(provider, target, raw, expected):
    provider.return_value = answer(
        {
            "query_status": "ok",
            "data": [ioc(raw, "ip:port", last_seen="2026-12-05 11:00:00 UTC")],
        }
    )
    http, report = request(URL + target)
    assert http == 200 and report["status"] == "ok"
    assert report["data"]["kind"] == "ip"
    assert report["data"]["iocs"][0]["indicator"] == expected
    assert report["data"]["iocs"][0]["last_seen"].startswith("2026-12-05T11:00:00")


def test_invalid_and_out_of_target_results_are_partial(provider):
    provider.return_value = answer(
        {
            "query_status": "ok",
            "data": [
                ioc("example.com", confidence_level=101, last_seen="not a date"),
                ioc("unrelated.example.com", identifier="2"),
                ioc("https://example.com.evil.example/path", "url", identifier="3"),
                ioc("https://user:secret@example.com/path", "url", identifier="4"),
                None,
            ],
        }
    )
    _, r = request(URL + "example.com")
    assert r["status"] == "partial" and len(r["warnings"]) == 1
    assert r["data"]["returned_count"] == 1 and r["data"]["skipped_count"] == 4
    assert r["data"]["iocs"][0]["confidence_level"] is None
    assert r["data"]["iocs"][0]["last_seen"] is None


def test_truncation_and_out_of_target_empty_are_not_no_data(provider):
    provider.side_effect = [
        answer(
            {
                "query_status": "ok",
                "data": [ioc("example.com", identifier=str(i)) for i in range(101)],
            }
        ),
        answer({"query_status": "ok", "data": [ioc("other.example.net")]}),
    ]
    _, r = request(URL + "example.com")
    assert r["data"]["truncated"] and r["status"] == "partial"
    assert r["data"]["returned_count"] == 100
    _, r = request(URL + "example.com?refresh=true")
    assert r["status"] == "partial" and not r["data"]["iocs"]


@pytest.mark.parametrize(
    "status,expected",
    [(401, "blocked"), (403, "blocked"), (429, "rate_limited"), (503, "unavailable")],
)
def test_provider_failure_not_cached(provider, status, expected):
    provider.return_value = answer(status=status)
    for _ in range(2):
        _, r = request(URL + "example.com")
        assert r["status"] == expected
        assert r["error"] and r["cached"] is False
    assert provider.call_count == 2


def test_no_data_and_malformed_response(provider):
    provider.side_effect = [
        answer({"query_status": "no_result"}),
        answer({"query_status": "ok", "data": "invalid"}),
    ]
    _, r = request(URL + "example.com")
    assert r["status"] == "no_data" and r["error"] is None
    assert request(URL + "example.com")[1]["cached"] is True
    _, r = request(URL + "example.com?refresh=true")
    assert r["status"] == "unavailable" and r["error"]


def test_missing_key_and_invalid_inputs_do_not_call_provider(provider, monkeypatch):
    monkeypatch.delenv("THREATFOX_API_KEY")
    _, r = request(URL + "example.com")
    assert r["status"] == "unavailable" and "not configured" in r["error"]["message"]
    for value in (
        "10.0.0.1",
        "127.0.0.1",
        "example.com:443",
        "2001:4860::1%eth0",
        "bad",
    ):
        assert request(URL + value)[0] == 400
    assert not provider.called


def test_rejected_valid_domain_is_blocked_not_no_data(provider):
    provider.side_effect = [
        answer(
            {
                "query_status": "illegal_search_term",
                "data": "The search_term you have provided is not valid",
            }
        ),
        answer({"query_status": "no_result"}),
        answer(
            {
                "query_status": "illegal_search_term",
                "data": "The search_term you have provided is not valid",
            }
        ),
    ]
    http, report = request(URL + "a1.rs")
    assert http == 200
    assert report["status"] == "blocked"
    assert report["data"]["provider_status"] == "illegal_search_term"
    assert report["error"] and "rejected" in report["error"]["message"]
    assert not report["data"]["iocs"] and not report["cached"]
    assert request(URL + "8.8.8.8")[1]["status"] == "no_data"
    assert request(URL + "a1.rs")[1]["status"] == "blocked"
    assert provider.call_count == 3
