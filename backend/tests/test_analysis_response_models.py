"""Contract checks for typed report data, including partial and failed analyses."""

from copy import deepcopy
from unittest.mock import patch

import pytest
from pydantic import ValidationError
from test_api_contract import fixture_data, request

from main import app
from routers import client_side, discovery, dns, server_side, threat_hunting
from schemas.report import ProviderHealthData
from services.client_side.page_analysis import new_report as new_html_report
from services.client_side.resource_analysis import new_report as new_resource_report
from services.discovery.content_discovery import new_report as new_content_report
from services.discovery.dangling_dns import new_report as new_dangling_report
from services.discovery.wildcard_dns import new_report as new_wildcard_report

# Every previously generic analysis route, except provider health, which is
# configuration-only and tested separately.
ROUTES = [
    (
        client_side,
        "get_page_analysis",
        "/api/client-side/example.com",
        "client-side:html",
        "scripts",
    ),
    (
        client_side,
        "get_resource_analysis",
        "/api/client-side/resources/example.com",
        "client-side:resource-intelligence",
        "scripts",
    ),
    (
        discovery,
        "get_cloud_storage",
        "/api/cloud-storage/example.com",
        "discovery:storage-dns",
        "references",
    ),
    (
        discovery,
        "get_content_discovery",
        "/api/cloud-storage/example.com/content",
        "discovery:storage-content",
        "references",
    ),
    (
        discovery,
        "get_dangling_dns",
        "/api/dangling-dns/example.com?hostname=example.com",
        "discovery:cname",
        "resolvers",
    ),
    (
        discovery,
        "get_wildcard_dns",
        "/api/wildcard-dns/example.com",
        "discovery:wildcard",
        "resolvers",
    ),
    (
        dns,
        "get_dns_security",
        "/api/dns-security/example.com",
        "general:dns-security",
        "dnssec",
    ),
    (
        server_side,
        "get_security_headers",
        "/api/server-side/headers/example.com",
        "server-side:headers",
        "https_redirects",
    ),
    (
        server_side,
        "get_cors_analysis",
        "/api/server-side/cors/example.com",
        "server-side:cors",
        "probes",
    ),
    (
        server_side,
        "get_cors_preflight",
        "/api/server-side/cors-preflight/example.com",
        "server-side:preflight",
        "probes",
    ),
    (
        server_side,
        "get_hsts_preload",
        "/api/server-side/hsts-preload/example.com",
        "server-side:preload",
        "preloaded_domain",
    ),
    (
        server_side,
        "get_public_documents",
        "/api/server-side/public-documents/example.com",
        "server-side:documents",
        "documents",
    ),
    (
        server_side,
        "get_tls_capabilities",
        "/api/server-side/tls-capabilities/example.com",
        "server-side:tls",
        "versions",
    ),
]


@pytest.mark.parametrize(
    "router,service,path,fixture,field", ROUTES, ids=[r[3] for r in ROUTES]
)
def test_report_data_preserves_exact_json(router, service, path, fixture, field):
    report = fixture_data(
        fixture, supplemental_evidence={"labels": ["observed"], "count": 1}
    )
    expected = deepcopy(report)
    with patch.object(router, service, return_value=report):
        http, result = request(path)
    assert http == 200
    assert result["data"] == expected


@pytest.mark.parametrize(
    "router,service,path,fixture,field", ROUTES, ids=[r[3] for r in ROUTES]
)
def test_report_data_rejects_wrong_known_field_types(
    router, service, path, fixture, field
):
    report = fixture_data(fixture, **{field: 123})
    with patch.object(router, service, return_value=report):
        http, result = request(path)
    assert http == 500
    assert result["error"]["code"] == "INTERNAL_ERROR"
    assert result["data"] == {}


@pytest.mark.parametrize(
    "router,service,path",
    [
        (router, service, path)
        for router, service, path, _, _ in ROUTES
        if service
        in {
            "get_page_analysis",
            "get_resource_analysis",
            "get_security_headers",
            "get_cors_analysis",
            "get_cors_preflight",
        }
    ]
    + [
        (
            threat_hunting,
            "get_script_inventory",
            "/api/threat-hunting/scripts/example.com",
        )
    ],
)
@pytest.mark.parametrize("scheme", ["ftp", "HTTP", ""])
def test_invalid_scheme_rejected_before_service_call(router, service, path, scheme):
    with patch.object(router, service) as mocked:
        http, result = request(f"{path}?scheme={scheme}")
    mocked.assert_not_called()
    assert http == 422
    assert result["error"]["code"] == "INVALID_PARAMETERS"


def test_all_success_models_are_analysis_specific():
    spec = app.openapi()
    for path, methods in spec["paths"].items():
        for method, operation in methods.items():
            responses = operation["responses"]
            success = responses["200"]["content"]["application/json"]["schema"]["$ref"]
            invalid = responses["422"]["content"]["application/json"]["schema"]["$ref"]
            assert success != invalid, (method, path)
            data = spec["components"]["schemas"][success.rsplit("/", 1)[-1]][
                "properties"
            ]["data"]
            assert "$ref" in data, (method, path)


def test_provider_health_configuration_is_strict():
    http, result = request("/api/reputation/provider-health")
    assert http == 200
    data = result["data"]
    assert ProviderHealthData.model_validate(data).model_dump() == data
    with pytest.raises(ValidationError):
        ProviderHealthData.model_validate(
            {"providers": [{"name": "Test", "configured": "false"}]}
        )


@pytest.mark.parametrize(
    "router,service,path,report",
    [
        (
            client_side,
            "get_page_analysis",
            "/api/client-side/example.com",
            new_html_report("example.com", "https://example.com/"),
        ),
        (
            client_side,
            "get_resource_analysis",
            "/api/client-side/resources/example.com",
            {
                **new_resource_report("example.com", "https://example.com/", False),
                "advisories": {"source": "OSV", "status": "not_checked", "results": []},
            },
        ),
        (
            discovery,
            "get_content_discovery",
            "/api/cloud-storage/example.com/content",
            new_content_report("example.com"),
        ),
        (
            discovery,
            "get_dangling_dns",
            "/api/dangling-dns/example.com?hostname=example.com",
            new_dangling_report("example.com", "example.com"),
        ),
        (
            discovery,
            "get_wildcard_dns",
            "/api/wildcard-dns/example.com",
            new_wildcard_report("example.com"),
        ),
    ],
)
def test_empty_evidence_reports_keep_original_shape(router, service, path, report):
    with patch.object(router, service, return_value=report):
        http, result = request(path)
    assert http == 200
    assert result["data"] == report


@pytest.mark.parametrize(
    "path,dependency",
    [
        (
            "/api/server-side/headers/example.com",
            "services.server_side.https_redirects.fetch_http_response",
        ),
        (
            "/api/server-side/tls-capabilities/example.com",
            "services.server_side.tls_capabilities.resolve_public_addresses",
        ),
        (
            "/api/server-side/hsts-preload/example.com",
            "services.server_side.hsts_preload.resolve_public_addresses",
        ),
    ],
)
def test_network_failures_keep_structured_reports(path, dependency):
    with patch(dependency, side_effect=OSError("offline test")):
        http, result = request(f"{path}?refresh=true")
    assert http == 200
    assert result["status"] == "unavailable"
    assert result["data"]
    assert result["error"] is not None
