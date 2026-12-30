"""Reverse-IP pagination/verification contract tests using fake provider data."""

from unittest.mock import Mock

import pytest
from test_api_contract import request

from routers import discovery
from services.common.ttl_cache import TTLCache
from services.discovery import reverse_ip

IP = "8.8.8.8"
URL = "/api/reverse-ip/" + IP
TIME = "2026-01-01T00:00:00+00:00"


def record(name, date=1700000000):
    return {"attributes": {"host_name": name, "date": date, "resolver": "test"}}


def envelope(rows, cursor=None, link=None):
    return {
        "data": rows,
        "meta": {"count": 85, **({"cursor": cursor} if cursor else {})},
        "links": {"next": link} if link else {},
    }


@pytest.fixture
def provider(monkeypatch):
    monkeypatch.setenv("VIRUSTOTAL_API_KEY", "test-key")
    monkeypatch.setattr(
        reverse_ip,
        "CACHE",
        TTLCache(ttl=3600, max_entries=256, cacheable=lambda _: True),
    )
    fetch = Mock()
    monkeypatch.setattr(reverse_ip.provider_http, "get", fetch)
    return fetch


def answer(payload, status=200):
    return Mock(status_code=status, json=Mock(return_value=payload))


def test_next_page_cache_and_deduplication(provider):
    provider.side_effect = [
        answer(
            envelope(
                [
                    record("WWW.EXAMPLE.COM."),
                    record("www.example.com", 1700000001),
                    record("other.example.com"),
                ],
                "page+2=",
            )
        ),
        answer(envelope([record("second.example.com")])),
    ]
    http, first = request(URL)
    assert http == 200 and first["status"] == "partial"
    assert first["data"]["next_cursor"] == "page+2="
    assert first["data"]["total_found"] == 2
    assert first["data"]["total_records"] == 85
    second_url = URL + "?cursor=page%2B2%3D"
    _, second = request(second_url)
    assert second["status"] == "ok"
    assert second["data"]["domains"] == ["second.example.com"]
    assert provider.call_args_list[0].kwargs["params"] == {"limit": 40}
    assert provider.call_args_list[1].kwargs["params"] == {
        "limit": 40,
        "cursor": "page+2=",
    }
    assert (
        provider.call_args_list[1].args[0]
        == reverse_ip.VIRUSTOTAL_URL + "/ip_addresses/" + IP + "/resolutions"
    )
    assert request(URL)[1]["cached"]
    assert request(second_url)[1]["cached"]
    assert provider.call_count == 2


def test_next_link_only_extracts_cursor_for_fixed_endpoint(provider):
    link = (
        reverse_ip.VIRUSTOTAL_URL
        + "/ip_addresses/"
        + IP
        + "/resolutions?limit=40&cursor=abc%2B"
    )
    provider.return_value = answer(envelope([record("a.example.com")], link=link))
    assert request(URL)[1]["data"]["next_cursor"] == "abc+"
    other = reverse_ip.parse_resolutions(
        envelope([], link="https://example.com/?cursor=abc"), IP
    )
    assert other["potentially_truncated"] and other["next_cursor"] is None
    loop = reverse_ip.parse_resolutions(envelope([], cursor="abc"), IP, "abc")
    assert loop["potentially_truncated"] and loop["next_cursor"] is None


def test_failure_on_next_page_keeps_first_and_allows_retry(provider):
    provider.side_effect = [
        answer(envelope([record("a.example.com")], "next")),
        answer({}, 429),
        answer(envelope([record("b.example.com")])),
    ]
    request(URL)
    assert request(URL + "?cursor=next")[1]["status"] == "rate_limited"
    assert request(URL)[1]["cached"]
    assert request(URL + "?cursor=next")[1]["data"]["domains"] == ["b.example.com"]
    assert provider.call_count == 3


def test_invalid_provider_data_is_not_empty_success(provider):
    provider.side_effect = [
        answer({"data": "invalid"}),
        answer(
            envelope(
                [
                    record("https://example.com/path"),
                    record("valid.example.com", "bad-date"),
                    record("*.example.com"),
                    None,
                ]
            )
        ),
    ]
    assert request(URL)[1]["status"] == "error"
    _, report = request(URL)
    assert report["status"] == "partial"
    assert report["data"]["domains"] == ["valid.example.com"]
    assert report["data"]["skipped_records"] == 4
    assert report["data"]["resolutions"][0]["last_seen"] is None


def test_cursor_validation_and_empty_first_page(provider):
    assert request(URL + "?cursor=%20")[0] == 422
    assert request(URL + "?cursor=" + "x" * 2049)[0] == 422
    assert not provider.called
    provider.return_value = answer({}, 404)
    assert request(URL)[1]["status"] == "no_data"
    assert request(URL + "?cursor=abc")[1]["status"] == "unavailable"


def dns_row(name, status, ipv4=None, ipv6=None, errors=None):
    return {
        "domain": name,
        "status": status,
        "ipv4": ipv4 or [],
        "ipv6": ipv6 or [],
        "errors": errors or {},
        "verified_at": TIME,
    }


def test_verification_restricted_to_cached_page_and_ip(provider, monkeypatch):
    provider.side_effect = [
        answer(envelope([record("a.example.com")], "next")),
        answer(envelope([record("b.example.net")])),
    ]
    mock_dns = Mock(
        return_value={
            "total_checked": 1,
            "results": [dns_row("b.example.net", "Resolved", ipv4=[IP])],
        }
    )
    monkeypatch.setattr(discovery, "verify_subdomains", mock_dns)

    def verify(names, cursor=None, url=URL):
        return request(
            url + "/verify", method="POST", body={"hostnames": names, "cursor": cursor}
        )

    assert verify(["a.example.com"])[0] == 409
    request(URL)
    request(URL + "?cursor=next")
    assert verify(["b.example.net"])[0] == 400
    assert verify(["b.example.net"], "next", "/api/reverse-ip/1.1.1.1")[0] == 409
    assert verify(["a.example.com"] * 16)[0] == 422
    assert not mock_dns.called
    http, report = verify(["B.EXAMPLE.NET."], "next")
    assert http == 200 and report["status"] == "ok"
    assert report["data"]["results"][0]["association"] == "match"
    assert report["cached"] is False
    assert provider.call_count == 2
    mock_dns.assert_called_once_with(["b.example.net"])


@pytest.mark.parametrize(
    "row,address,association",
    [
        (dns_row("a.example.com", "Resolved", [IP]), IP, "match"),
        (
            dns_row("a.example.com", "Resolved", [IP], errors={"AAAA": "Timeout"}),
            IP,
            "match",
        ),
        (dns_row("a.example.com", "Resolved", ["1.1.1.1"]), IP, "different_ip"),
        (dns_row("a.example.com", "NXDOMAIN"), IP, "not_resolved"),
        (dns_row("a.example.com", "No A/AAAA"), IP, "not_resolved"),
        (
            dns_row("a.example.com", "Timeout", errors={"A": "Timeout"}),
            IP,
            "inconclusive",
        ),
        (
            dns_row(
                "a.example.com", "Resolved", ["1.1.1.1"], errors={"AAAA": "Timeout"}
            ),
            IP,
            "inconclusive",
        ),
        (
            dns_row("a.example.com", "Resolved", ipv6=["2001:4860:4860:0:0:0:0:8888"]),
            "2001:4860:4860::8888",
            "match",
        ),
    ],
)
def test_association_evidence(row, address, association):
    assert reverse_ip.association_for(address, row) == association
