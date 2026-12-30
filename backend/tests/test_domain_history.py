"""Offline tests: provider inputs/results, scope, cache and API contract."""

from unittest.mock import Mock, patch

import pytest
from test_api_contract import request

from routers import domain
from schemas.api import APIStatus
from services.common.ttl_cache import TTLCache
from services.domain import certificate_history as ct
from services.domain import dns_history as dns
from services.domain import history_client
from services.domain.history_client import HistoryProviderError

TARGET = "shop.example.com"


def certificate(identifier=123, **values):
    return {
        "id": identifier,
        "common_name": TARGET,
        "name_value": f"{TARGET}\n*.{TARGET}\napi.{TARGET}",
        "issuer_name": "Example CA",
        "serial_number": "abcd",
        "entry_timestamp": "2026-01-01T12:00:00",
        "not_before": "2026-01-01T00:00:00",
        "not_after": "2026-04-01T00:00:00",
        **values,
    }


def resolution(**values):
    return {
        "type": "resolution",
        "attributes": {
            "host_name": TARGET,
            "ip_address": "192.0.2.1",
            "date": 1700000000,
            "resolver": "VirusTotal",
            **values,
        },
    }


def test_ct_scope_and_deduplication():
    entries, malformed = ct.parse_certificate_rows(
        [
            certificate(
                name_value=f"{TARGET}\n*.{TARGET}\nmail.example.com\nnot{TARGET}\nx.{TARGET}.evil.net"
            ),
            certificate(
                name_value=f"api.{TARGET}\n*.{TARGET}",
                entry_timestamp="2025-12-31T01:00:00",
            ),
            certificate(
                456, common_name="mail.example.com", name_value="mail.example.com"
            ),
            certificate(789, common_name="evil.net", name_value=f"cdn.{TARGET}"),
        ],
        TARGET,
    )
    assert malformed == 0
    assert len(entries) == 2
    merged = next(item for item in entries if item["id"] == "123")
    assert merged["names"] == [f"*.{TARGET}", f"api.{TARGET}", TARGET]
    assert merged["logged_at"] == "2025-12-31T01:00:00+00:00"
    other = next(item for item in entries if item["id"] == "789")
    assert other["common_name"] is None
    assert other["names"] == [f"cdn.{TARGET}"]


def test_ct_returns_both_query_types_and_standard_response():
    with patch.object(
        ct, "fetch_history_json", side_effect=[[certificate()], [certificate(456)]]
    ) as lookup:
        report = ct.fetch_certificate_history(TARGET)
    assert report["status"] == "ok" and report["error"] is None
    assert report["data"]["queries_completed"] == 2
    assert report["data"]["total_observed"] == 2
    assert report["data"]["unique_names"] == 3
    calls = lookup.call_args_list
    assert [call.kwargs["params"]["q"] for call in calls] == [TARGET, "%." + TARGET]
    assert all(
        call.args[0] == ct.URL and call.kwargs["params"]["output"] == "json"
        for call in calls
    )


def test_ct_partial_and_truncation_preserve_useful_data():
    with patch.object(
        ct,
        "fetch_history_json",
        side_effect=[
            [certificate()],
            HistoryProviderError(APIStatus.UNAVAILABLE, "Timeout"),
        ],
    ):
        result = ct.fetch_certificate_history(TARGET)
    assert result["status"] == "partial"
    assert result["data"]["total_observed"] == 1
    assert result["data"]["queries_completed"] == 1
    assert result["warnings"] and result["error"] is None
    with (
        patch.object(ct, "MAX_CERTIFICATES", 1),
        patch.object(
            ct, "fetch_history_json", return_value=[certificate(), certificate(456)]
        ),
    ):
        result = ct.fetch_certificate_history(TARGET)
    assert result["status"] == "partial"
    assert result["data"]["truncated"] is True
    assert result["data"]["total_observed"] == 2
    assert len(result["data"]["certificates"]) == 1


@pytest.mark.parametrize("status", [APIStatus.BLOCKED, APIStatus.RATE_LIMITED])
def test_ct_does_not_retry_block_or_quota(status):
    with patch.object(
        ct,
        "fetch_history_json",
        side_effect=HistoryProviderError(status, "Provider denied"),
    ) as fetch:
        report = ct.fetch_certificate_history(TARGET)
    assert report["status"] == status
    assert report["error"] and report["data"]["queries_completed"] == 0
    fetch.assert_called_once()


def test_ct_empty_is_not_unavailable():
    with patch.object(ct, "fetch_history_json", return_value=[]):
        report = ct.fetch_certificate_history(TARGET)
    assert report["status"] == "no_data"
    with patch.object(
        ct,
        "fetch_history_json",
        side_effect=HistoryProviderError(APIStatus.UNAVAILABLE, "Timed out"),
    ):
        report = ct.fetch_certificate_history(TARGET)
    assert report["status"] == "unavailable"


def test_ct_malformed_and_unrelated_names_not_injected():
    entries, malformed = ct.parse_certificate_rows(
        [
            {"id": "not-an-id"},
            None,
            certificate(
                999,
                name_value="<script>alert(1)</script>",
                common_name="notexample.com",
            ),
            certificate(not_before="invalid", not_after="2026-01-01T12:00:00"),
        ],
        TARGET,
    )
    assert malformed == 3
    assert len(entries) == 1 and entries[0]["not_before"] is None


def test_dns_history_uses_fixed_virus_total_endpoint_and_no_pagination_follow():
    body = {
        "data": [
            resolution(),
            resolution(ip_address="2001:db8::1"),
            resolution(),
            resolution(host_name="other.example.com"),
            resolution(ip_address="not an IP"),
        ],
        "meta": {"count": 70},
        "links": {"next": "https://untrusted.example.net/follow"},
    }
    with (
        patch.dict("os.environ", {"VIRUSTOTAL_API_KEY": "synthetic"}),
        patch.object(dns, "fetch_history_json", return_value=body) as lookup,
    ):
        report = dns.fetch_dns_history(TARGET)
    lookup.assert_called_once()
    call = lookup.call_args
    assert call.args[0] == f"{dns.BASE}/{TARGET}/resolutions"
    assert call.kwargs["params"] == {"limit": 40}
    assert call.kwargs["headers"] == {"x-apikey": "synthetic"}
    assert report["status"] == "partial" and report["error"] is None
    assert report["data"]["total_returned"] == 2
    assert report["data"]["provider_total"] == 70
    assert report["data"]["malformed_count"] == 2
    assert report["data"]["potentially_truncated"] is True
    assert {item["ip"] for item in report["data"]["resolutions"]} == {
        "192.0.2.1",
        "2001:db8::1",
    }
    assert "synthetic" not in str(report)


def test_dns_scope_exact_hostname_and_ipv6_normalization():
    report = dns.parse_resolutions(
        {
            "data": [
                resolution(ip_address="2001:0db8:0:0:0:0:0:1"),
                resolution(ip_address="2001:db8::1"),
                resolution(host_name=f"api.{TARGET}"),
                resolution(date="not-a-timestamp"),
            ]
        },
        TARGET,
    )
    assert report["total_returned"] == 1
    assert report["resolutions"][0]["ip"] == "2001:db8::1"
    assert report["malformed_count"] == 2


@pytest.mark.parametrize("raw", [None, {"data": []}])
def test_dns_no_data(raw):
    with (
        patch.dict("os.environ", {"VIRUSTOTAL_API_KEY": "synthetic"}),
        patch.object(dns, "fetch_history_json", return_value=raw),
    ):
        assert dns.fetch_dns_history(TARGET)["status"] == "no_data"


def test_dns_invalid_results_are_not_no_data():
    with (
        patch.dict("os.environ", {"VIRUSTOTAL_API_KEY": "synthetic"}),
        patch.object(
            dns,
            "fetch_history_json",
            return_value={"data": [resolution(host_name="elsewhere.com")]},
        ),
    ):
        report = dns.fetch_dns_history(TARGET)
    assert report["status"] == "error"
    assert report["data"]["resolutions"] == []


def test_dns_missing_key_does_not_contact_provider():
    with (
        patch.dict("os.environ", {"VIRUSTOTAL_API_KEY": ""}),
        patch.object(dns, "fetch_history_json") as fetch,
    ):
        assert dns.fetch_dns_history(TARGET)["status"] == "unavailable"
    fetch.assert_not_called()


def test_history_cache_and_refresh():
    c = TTLCache(ttl=60, max_entries=2, cacheable=lambda value: value["status"] == "ok")
    with (
        patch.object(ct, "CACHE", c),
        patch.object(ct, "fetch_history_json", return_value=[certificate()]) as fetch,
    ):
        first = ct.get_certificate_history(TARGET)
        second = ct.get_certificate_history(TARGET)
        third = ct.get_certificate_history(TARGET, refresh=True)
    assert (
        first["cached"] is False
        and second["cached"] is True
        and third["cached"] is False
    )
    assert first["checked_at"] == second["checked_at"]
    assert fetch.call_count == 4


@pytest.mark.parametrize(
    "endpoint,service,fixture,source",
    [
        (
            "certificate-history",
            "get_certificate_history",
            ct.empty_data(TARGET),
            "crt.sh",
        ),
        ("dns-history", "get_dns_history", dns.empty_data(TARGET), "VirusTotal"),
    ],
)
def test_history_http_contract(endpoint, service, fixture, source):
    from services.common.api_result import response

    with patch.object(
        domain,
        service,
        return_value=response(TARGET, source, fixture, APIStatus.NO_DATA, cached=False),
    ) as get_history:
        status, report = request(f"/api/domain/{TARGET}/{endpoint}?refresh=true")
    assert status == 200
    assert report["status"] == "no_data" and report["target"] == TARGET
    get_history.assert_called_once_with(TARGET, refresh=True)
    with patch.object(domain, service) as invalid:
        status, report = request(f"/api/domain/github.io/{endpoint}")
    assert status == 400
    invalid.assert_not_called()


def mock_http(status, chunks):
    value = Mock()
    value.status_code = status
    value.iter_content.return_value = iter(chunks)
    context = Mock()
    context.__enter__ = Mock(return_value=value)
    context.__exit__ = Mock(return_value=False)
    return context


def test_bounded_http_client_rejects_redirect_oversized_and_invalid_json():
    cases = [
        (302, [b"{}"], APIStatus.UNAVAILABLE),
        (429, [], APIStatus.RATE_LIMITED),
        (403, [], APIStatus.BLOCKED),
        (200, [b"x" * 9], APIStatus.UNAVAILABLE),
        (200, [b"<html>"], APIStatus.ERROR),
    ]
    for status, chunks, expected in cases:
        with patch.object(
            history_client.provider_http, "get", return_value=mock_http(status, chunks)
        ) as get:
            with pytest.raises(HistoryProviderError) as result:
                history_client.fetch_history_json(
                    ct.URL, "Test", params={}, max_bytes=8
                )
        assert result.value.status == expected
        assert get.call_args.kwargs["allow_redirects"] is False
        assert get.call_args.kwargs["stream"] is True


def test_bounded_http_client_parses_valid_json_and_vt_404():
    with patch.object(
        history_client.provider_http, "get", return_value=mock_http(200, [b"[", b"]"])
    ):
        assert (
            history_client.fetch_history_json(ct.URL, "Test", params={}, max_bytes=8)
            == []
        )
    with patch.object(
        history_client.provider_http, "get", return_value=mock_http(404, [])
    ):
        assert (
            history_client.fetch_history_json(
                dns.BASE, "Test", params={}, max_bytes=8, not_found_empty=True
            )
            is None
        )
