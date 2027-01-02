"""Offline regression checks: typed errors, malformed providers and diagnostics."""

import json
from unittest.mock import Mock, patch

import pytest
import requests
from pydantic import ValidationError
from test_api_contract import request

from routers import network
from schemas.api import APIStatus as S
from schemas.api import ReportResponse
from services.common import ipinfo
from services.common.api_result import respond, response
from services.common.outcomes import mark_failure
from services.dns import doh_client
from services.domain import hosting_summary, ip_privacy
from services.reputation import (
    abuseipdb,
    threatfox,
    urlhaus,
    urlscan,
    virustotal_reputation,
)
from services.reputation.outcomes import reputation_outcome


def answer(payload, status=200):
    result = Mock(status_code=status)
    result.json.return_value = payload
    return result


def test_status_and_code_do_not_depend_on_message():
    for message in ("Connection failed", "blocked", "HTTP 429", "different wording"):
        report = mark_failure({"status": "error"}, S.UNAVAILABLE, "BUSY", message)
        result = respond("example.com", "provider", report, reputation_outcome)
        assert result["status"] == "unavailable"
        assert result["error"] == {"code": "BUSY", "message": message}
        assert "_failure" not in result["data"]
    assert reputation_outcome({"status": "error", "error": "HTTP 429"})[0] == S.ERROR


@pytest.mark.parametrize(
    "module,method,key,call,payload",
    [
        (
            virustotal_reputation,
            "get",
            "VIRUSTOTAL_API_KEY",
            lambda: virustotal_reputation._fetch_virustotal_reputation("example.com"),
            {"data": {"attributes": {"last_analysis_stats": "invalid"}}},
        ),
        (
            virustotal_reputation,
            "get",
            "VIRUSTOTAL_API_KEY",
            lambda: virustotal_reputation._fetch_virustotal_reputation("example.com"),
            {"data": {"attributes": {"last_analysis_stats": {"malicious": "0"}}}},
        ),
        (
            abuseipdb,
            "get",
            "ABUSEIPDB_API_KEY",
            lambda: abuseipdb._fetch("8.8.8.8"),
            {"data": {"abuseConfidenceScore": "0"}},
        ),
        (
            urlhaus,
            "post",
            "URLHAUS_API_KEY",
            lambda: urlhaus._fetch("example.com"),
            {"query_status": "ok", "urls": {}},
        ),
        (
            urlscan,
            "get",
            "URLSCAN_API_KEY",
            lambda: urlscan._fetch("example.com"),
            {"results": ["not a record"]},
        ),
        (
            threatfox,
            "post",
            "THREATFOX_API_KEY",
            lambda: threatfox._fetch("example.com", "domain"),
            [],
        ),
    ],
)
def test_malformed_provider_response_is_not_negative_evidence(
    monkeypatch, module, method, key, call, payload
):
    monkeypatch.setenv(key, "synthetic-key")
    with patch.object(module.provider_http, method, return_value=answer(payload)):
        report = call()
    result = respond("example.com", "provider", report, reputation_outcome)
    assert result["status"] == "error"
    assert result["error"]["code"] == "INVALID_PROVIDER_RESPONSE"
    assert "synthetic-key" not in str(result)
    assert "_failure" not in result["data"]


@pytest.mark.parametrize(
    "http,status",
    [(401, "blocked"), (403, "blocked"), (429, "rate_limited"), (503, "unavailable")],
)
def test_provider_http_status_is_explicit(monkeypatch, http, status):
    monkeypatch.setenv("VIRUSTOTAL_API_KEY", "synthetic")
    with patch.object(
        virustotal_reputation.provider_http, "get", return_value=answer({}, http)
    ):
        report = virustotal_reputation._fetch_virustotal_reputation("example.com")
    assert reputation_outcome(report)[0] == status


def test_timeout_and_invalid_json_are_distinct(monkeypatch):
    monkeypatch.setenv("VIRUSTOTAL_API_KEY", "synthetic")
    invalid = answer({})
    invalid.json.side_effect = ValueError("secret provider body")
    with patch.object(
        virustotal_reputation.provider_http,
        "get",
        side_effect=[requests.Timeout("secret"), invalid],
    ):
        timeout = virustotal_reputation._fetch_virustotal_reputation("example.com")
        malformed = virustotal_reputation._fetch_virustotal_reputation("example.com")
    assert reputation_outcome(timeout)[0] == S.UNAVAILABLE
    assert reputation_outcome(malformed)[0] == S.ERROR
    assert "secret" not in str(timeout) + str(malformed)


@pytest.mark.parametrize(
    "payload",
    [
        {"Status": 0, "Answer": [{}]},
        {"Status": 0, "Answer": [{"type": 1, "data": []}]},
        {"Status": True},
    ],
)
def test_malformed_dns_rows_do_not_become_no_records(payload):
    with patch.object(doh_client.provider_http, "get", return_value=answer(payload)):
        result = doh_client.doh_query("example.com", "A")
    assert result["error"] and result["records"] == []


def test_invalid_ipinfo_fields_do_not_crash_domain_aggregation(monkeypatch):
    monkeypatch.setenv("IPINFO_TOKEN", "synthetic")
    with patch.object(
        ipinfo.provider_http, "get", return_value=answer({"as_name": ["bad"]})
    ):
        result = hosting_summary.get_hosting_info(["8.8.8.8"])
    assert result["providers"] == []
    assert result["ip_details"][0]["error"]
    assert "_failure" not in result["ip_details"][0]


@pytest.mark.parametrize(
    "operator_fields,service",
    [
        ({}, None),
        ({"operator": None}, None),
        ({"operator": {}}, None),
        ({"operator": {"name": "Example VPN"}}, "Example VPN"),
    ],
)
def test_proxycheck_optional_operator_preserves_valid_detections(
    operator_fields, service
):
    payload = {
        "status": "ok",
        "8.8.8.8": {
            "detections": {"vpn": False, "hosting": True},
            **operator_fields,
        },
    }
    with patch.object(ip_privacy.provider_http, "get", return_value=answer(payload)):
        result = ip_privacy._fetch_ip_privacy("8.8.8.8")
    assert result["error"] is None
    assert result["vpn"] is False
    assert result["hosting"] is True
    assert result["proxy"] is None
    assert result["service"] == service


@pytest.mark.parametrize("operator", [[], False, "unexpected", {"name": 42}])
def test_proxycheck_malformed_operator_is_still_rejected(operator):
    payload = {
        "status": "ok",
        "8.8.8.8": {
            "detections": {"vpn": True},
            "operator": operator,
        },
    }
    with patch.object(ip_privacy.provider_http, "get", return_value=answer(payload)):
        result = ip_privacy._fetch_ip_privacy("8.8.8.8")
    assert result.failure.code == "INVALID_PROVIDER_RESPONSE"


def test_malformed_privacy_detection_is_not_a_negative_finding():
    with patch.object(
        ip_privacy.provider_http,
        "get",
        return_value=answer(
            {"status": "ok", "8.8.8.8": {"detections": {"vpn": "false"}}}
        ),
    ):
        result = ip_privacy._fetch_ip_privacy("8.8.8.8")
    assert result.failure.status == S.ERROR


@pytest.mark.parametrize(
    "change",
    [
        {"cached": "false"},
        {"checked_at": "2026-01-01T00:00:00"},
        {"extra": "unexpected"},
        {"warnings": [123]},
    ],
)
def test_envelope_rejects_invalid_field_types(change):
    example = response("example.com", "provider", {})
    with pytest.raises(ValidationError):
        ReportResponse.model_validate({**example, **change})


def test_request_id_correlates_success_and_failure_without_target_or_exception_text(
    caplog,
):
    import logging

    with caplog.at_level(logging.INFO, logger="uvicorn.error"):
        code, _ = request("/api/status", return_headers=True)
        with patch.object(
            network,
            "get_bgp_info",
            side_effect=RuntimeError("sensitive upstream value"),
        ):
            bad, _ = request(
                "/api/network/bgp/8.8.8.8?token=private-value", return_headers=True
            )
    # The harness includes headers as its first value in this mode.
    assert code[0] == 200 and bad[0] == 500
    success_id, failure_id = code[1]["x-request-id"], bad[1]["x-request-id"]
    assert success_id != failure_id and len(success_id) == len(failure_id) == 32
    events = [
        json.loads(record.getMessage())
        for record in caplog.records
        if record.getMessage().startswith("{")
    ]
    assert any(
        e["event"] == "request_completed" and e["request_id"] == success_id
        for e in events
    )
    assert any(
        e["event"] == "request_failed" and e["request_id"] == failure_id for e in events
    )
    assert any(
        e["event"] == "request_completed"
        and e["request_id"] == failure_id
        and e["status"] == 500
        for e in events
    )
    assert (
        "private-value" not in caplog.text
        and "sensitive upstream value" not in caplog.text
    )
