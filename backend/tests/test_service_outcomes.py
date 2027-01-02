"""Service outcomes remain independent of presentation and transport."""

import json
import ssl
import subprocess
from copy import deepcopy
from unittest.mock import patch

import pytest

from schemas.api import APIStatus as S
from services.common import process_runner
from services.common.api_result import respond
from services.common.deadline import DeadlineExceeded
from services.common.network import DestinationBlocked
from services.common.outcomes import failure_code, failure_status, mark_failure
from services.common.ttl_cache import TTLCache
from services.reputation.outcomes import reputation_outcome
from services.server_side import (
    cors_analysis,
    cors_preflight,
    https_redirects,
    public_documents,
    security_headers,
)
from services.server_side.outcomes import (
    cors_outcome,
    documents_outcome,
    headers_outcome,
)


def test_typed_failure_survives_copy_cache_and_worker_transfer():
    original = mark_failure({"status": "error"}, S.BLOCKED, "POLICY_BLOCKED", "Refused")
    assert "_failure" not in original
    for report in (original.copy(), deepcopy(original)):
        assert failure_status(report) == S.BLOCKED
        assert failure_code(report) == "POLICY_BLOCKED"
    cache = TTLCache(ttl=60, max_entries=2, cacheable=lambda value: True)
    first = cache.get_or_fetch("test", lambda: original)
    second = cache.get_or_fetch("test", lambda: pytest.fail("cache miss"))
    assert first["cached"] is False
    assert second["cached"] is True
    assert "cached" not in original

    process = subprocess.CompletedProcess(
        [], 0, "RESULT:" + process_runner.encode_worker_result(second), ""
    )
    transferred = process_runner.worker_result(process, "RESULT:")
    assert failure_status(transferred) == S.BLOCKED
    assert failure_code(transferred) == "POLICY_BLOCKED"
    result = respond("example.com", "test", transferred, reputation_outcome)
    assert result["error"] == {"code": "POLICY_BLOCKED", "message": "Refused"}
    assert result["data"] == {"status": "error", "error": "Refused", "cached": True}
    assert "failure" not in json.dumps(result["data"])


@pytest.mark.parametrize(
    "frame",
    [
        {"data": [], "failure": None},
        {"data": {}, "failure": []},
        {"data": {}, "failure": {"status": "blocked"}},
        {"data": {}, "failure": {"status": "ok", "code": "BAD"}},
    ],
)
def test_worker_rejects_invalid_frame(frame):
    process = subprocess.CompletedProcess([], 0, "RESULT:" + json.dumps(frame), "")
    try:
        report = process_runner.worker_result(process, "RESULT:")
    except ValueError:
        return
    assert report is None


@pytest.mark.parametrize(
    "module,method",
    [
        (cors_analysis, "fetch_cors_response"),
        (cors_preflight, "fetch_options"),
    ],
)
def test_cors_policy_failure_is_not_message_matching(module, method):
    with patch.object(
        module, method, side_effect=DestinationBlocked("different policy wording")
    ):
        probe = (
            module.trace_probe("https://example.com/", module.TEST_ORIGINS[0])[0]
            if module is cors_analysis
            else module.run_probe("https://example.com/", False)
        )
    probe["error"] = "Different message"
    assert cors_outcome({"status": "partial", "probes": [probe]})[0] == S.BLOCKED
    plain = dict(probe)
    plain["error"] = "Destination blocked by the public IP policy"
    assert cors_outcome({"status": "partial", "probes": [plain]})[0] == S.UNAVAILABLE


@pytest.mark.parametrize("module", [cors_analysis, cors_preflight])
def test_cors_challenge_with_http_200(module):
    response = {"http_status": 200, "headers": {"cf-mitigated": ["challenge"]}}
    probe = (
        module.analyze_probe(module.TEST_ORIGINS[0], response)
        if module is cors_analysis
        else module.analyze_options(response)
    )
    probe["error"] = "Changed challenge explanation"
    assert cors_outcome({"status": "partial", "probes": [probe]})[0] == S.BLOCKED


def test_header_challenge_metadata_survives_cache():
    report = {
        "url": "https://example.com/",
        "http_status": 200,
        "connected_ip": "8.8.8.8",
        "headers": {"cf-mitigated": ["challenge"]},
    }
    cache = TTLCache(ttl=60, max_entries=2, cacheable=lambda _: True)
    with (
        patch.object(
            security_headers, "get_https_redirects", return_value=({}, report)
        ),
        patch.object(security_headers, "CACHE", cache),
    ):
        result = security_headers.get_security_headers("example.com")
        cached = security_headers.get_security_headers("example.com")
    for value in (result, cached):
        value["access_status"] = "New user-facing label"
        assert headers_outcome(value)[0] == S.BLOCKED


@pytest.mark.parametrize(
    "error,status,code",
    [
        (DestinationBlocked("Policy refusal"), S.BLOCKED, "DESTINATION_BLOCKED"),
        (ssl.SSLError("Certificate rejected"), S.UNAVAILABLE, "TLS_FAILED"),
        (
            ConnectionRefusedError("Connection refused"),
            S.UNAVAILABLE,
            "CONNECTION_FAILED",
        ),
        (DeadlineExceeded("Budget expired"), S.UNAVAILABLE, "TIMEOUT"),
        (ValueError("Unexpected protocol data"), S.UNAVAILABLE, "RESPONSE_UNAVAILABLE"),
    ],
)
def test_header_transport_failure_keeps_typed_outcome(error, status, code):
    with patch.object(https_redirects, "fetch_http_response", side_effect=error):
        report = security_headers._fetch_security_headers("example.com")
    report["analysis_warning"] = "Diagnostic wording has changed."
    result = respond("https://example.com/", "HTTP response", report, headers_outcome)
    assert result["status"] == status.value
    assert result["error"]["code"] == code
    assert result["data"]["http_status"] is None
    assert "_failure" not in result["data"]
    assert "_failure" not in result["data"]["https_redirects"]["https"]


@pytest.mark.parametrize("status", [S.BLOCKED, S.RATE_LIMITED])
def test_document_failure_survives_projection(status):
    doc = public_documents.unavailable_document("Changed reason", [], status)
    with patch.object(public_documents, "fetch_document", return_value=doc):
        observed = public_documents.inspect_document("example.com", "robots.txt")
    assert (
        documents_outcome({"status": "partial", "documents": [observed]})[0] == status
    )
    assert (
        documents_outcome(
            {
                "status": "partial",
                "documents": [{"status": "unavailable", "reason": "HTTP 429"}],
            }
        )[0]
        == S.UNAVAILABLE
    )


@pytest.mark.parametrize(
    "http_status,expected",
    [(403, S.BLOCKED), (429, S.RATE_LIMITED), (503, S.UNAVAILABLE)],
)
def test_public_document_http_status_is_classified_before_message(
    http_status, expected
):
    from contextlib import contextmanager
    from unittest.mock import Mock

    @contextmanager
    def response(*args, **kwargs):
        value = Mock(status=http_status)
        value.getheader.side_effect = lambda name, default=None: default
        yield value, None

    with patch.object(public_documents, "open_response", response):
        observed = public_documents.inspect_document("example.com", "robots.txt")
    observed["reason"] = "New diagnostic"
    assert (
        documents_outcome({"status": "partial", "documents": [observed]})[0] == expected
    )
