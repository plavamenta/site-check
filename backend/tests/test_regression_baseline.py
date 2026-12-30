"""Offline reproductions of defects awaiting the corresponding refactor phase.

Strict xfail keeps a known defect visible and makes an unexpected fix fail CI
until its marker is removed. Fixtures never use a real provider or API key.
"""
from types import SimpleNamespace
from unittest.mock import Mock, patch

import pytest
from fastapi import HTTPException

from routers import reputation
from services.dns import doh_client
from services.domain import domain_info


@pytest.mark.xfail(strict=True, raises=AttributeError, reason="R09 / Phase 2: RDAP non-object payload")
def test_rdap_non_object_payload_returns_a_structured_error():
    response = Mock(status_code=200)
    response.json.return_value = []
    with (
        patch.object(domain_info, "extract_domain", return_value=SimpleNamespace(
            top_domain_under_public_suffix="example.com"
        )),
        patch.object(domain_info, "get_rdap_server", return_value="https://rdap.example.com"),
        patch.object(domain_info.provider_http, "get", return_value=response),
    ):
        result = domain_info.get_rdap_domain_info("example.com")
    assert result["registered_domain"] == "example.com"
    assert result["error"]
    assert result["registrar"] is None


@pytest.mark.xfail(strict=True, raises=AttributeError, reason="R10 / Phase 2: DoH non-object payload")
def test_doh_non_object_payload_returns_a_structured_error():
    response = Mock(status_code=200)
    response.json.return_value = []
    with patch.object(doh_client.provider_http, "get", return_value=response):
        result = doh_client.doh_query("example.com", "A")
    assert result["records"] == []
    assert result["error"]
    assert result["response_code"] is None


@pytest.mark.parametrize("url", [
    pytest.param("https://example.com:bad/a", id="invalid-port"),
    pytest.param("https://example.com:8443/a", id="nonstandard-port"),
    pytest.param("https://example.com/" + "a" * 3000, id="overlong-path"),
])
@pytest.mark.xfail(strict=True, raises=pytest.fail.Exception, reason="R11 / Phase 3: URL validation before provider submission")
def test_virustotal_rejects_invalid_target_before_contacting_provider(url):
    with patch.object(reputation, "get_virustotal_reputation", return_value={
        "status": "no_data", "error": None,
    }) as provider:
        with pytest.raises(HTTPException) as raised:
            reputation.virustotal_reputation("example.com", url)
        assert raised.value.status_code == 400
        provider.assert_not_called()
