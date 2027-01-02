"""Offline HTTP-level contract checks, with no provider/network calls."""

import asyncio
import json
from copy import deepcopy
from pathlib import Path
from unittest.mock import patch
from urllib.parse import urlsplit

import pytest
from fastapi import FastAPI, HTTPException
from pydantic import ValidationError

from error_handlers import register_exception_handlers
from main import app
from routers import (
    client_side,
    discovery,
    dns,
    domain,
    network,
    reputation,
    server_side,
)
from schemas.api import APIStatus as S
from schemas.api import ReportResponse
from services.client_side.page_analysis import new_report as new_html_report
from services.common.api_result import response
from services.common.outcomes import mark_failure
from services.discovery.content_discovery import new_report as new_content_report
from services.discovery.dangling_dns import new_report as new_dangling_report
from services.discovery.wildcard_dns import new_report as new_wildcard_report
from services.dns import dns_comparison as comparison_service
from services.dns.dns_comparison import create_comparison_cache
from services.dns.outcomes import dns_comparison_outcome

KEYS = {
    "status",
    "target",
    "source",
    "checked_at",
    "cached",
    "data",
    "warnings",
    "error",
}
TIME = "2026-01-01T00:00:00+00:00"
FIXTURE_DATA = json.loads(
    (
        Path(__file__).resolve().parents[2]
        / "frontend/tests/fixtures/reportResponses.json"
    ).read_text()
)


def fixture_data(key, **changes):
    return {**deepcopy(FIXTURE_DATA[key]["data"]), **changes}


def cors_failure_data(http_status):
    probe = deepcopy(FIXTURE_DATA["server-side:cors"]["data"]["probes"][0])
    probe.update(
        status="incomplete",
        http_status=http_status,
        origin_policy=None,
        credentials_advertised=None,
        vary_origin=None,
        allow_origin=[],
        allow_credentials=[],
        error=f"HTTP {http_status}",
        final_url=None,
    )
    return probe


def request(path, *, method="GET", body=None, application=app, return_headers=False):
    """Small ASGI harness, so tests need no optional HTTP client dependency."""
    parsed = urlsplit(path)
    data = json.dumps(body).encode() if body is not None else b""
    events = []
    sent = False
    finished = asyncio.Event()

    async def receive():
        nonlocal sent
        if not sent:
            sent = True
            return {"type": "http.request", "body": data, "more_body": False}
        await finished.wait()
        return {"type": "http.disconnect"}

    async def send(event):
        events.append(event)
        if event["type"] == "http.response.body" and not event.get("more_body", False):
            finished.set()

    async def run():
        try:
            await application(
                {
                    "type": "http",
                    "asgi": {"version": "3.0"},
                    "http_version": "1.1",
                    "scheme": "http",
                    "method": method,
                    "path": parsed.path,
                    "raw_path": parsed.path.encode(),
                    "query_string": parsed.query.encode(),
                    "headers": [
                        (b"host", b"localhost"),
                        (b"content-type", b"application/json"),
                    ],
                    "client": ("127.0.0.1", 10000),
                    "server": ("test", 80),
                    "root_path": "",
                },
                receive,
                send,
            )
        except Exception:
            # ServerErrorMiddleware deliberately re-raises after sending a 500.
            if not any(event.get("status") == 500 for event in events):
                raise

    asyncio.run(run())
    start = next(event for event in events if event["type"] == "http.response.start")
    payload = json.loads(
        b"".join(
            event.get("body", b"")
            for event in events
            if event["type"] == "http.response.body"
        )
    )
    assert set(payload) == KEYS
    ReportResponse.model_validate(payload)
    if return_headers:
        headers = {key.decode(): value.decode() for key, value in start["headers"]}
        return (start["status"], headers), payload
    return start["status"], payload


def dns_report(*, errors=None, ips=None):
    ips = ips or []
    return {
        "domain": "example.com",
        "resolvers": [
            {
                "resolver": "Cloudflare",
                "server": "1.1.1.1",
                "ipv4": ips,
                "ipv6": [],
                "errors": errors or {},
                "response_time": 1.5,
            }
        ],
        "unique_ipv4": ips,
        "unique_ipv6": [],
        "different_responses": None,
        "checked_at": TIME,
        "cached": False,
    }


@pytest.mark.parametrize(
    "errors,ips,expected",
    [
        ({"A": "Timeout", "AAAA": "DNS lookup failed"}, [], "unavailable"),
        ({"A": "NXDOMAIN", "AAAA": "NXDOMAIN"}, [], "no_data"),
        ({}, [], "no_data"),
        ({"AAAA": "Timeout"}, ["8.8.8.8"], "partial"),
        ({"AAAA": "Timeout"}, [], "partial"),
        ({}, ["8.8.8.8"], "ok"),
    ],
)
def test_dns_and_discovery_distinguish_absence_and_failure(errors, ips, expected):
    report = dns_report(errors=errors, ips=ips)
    for router, path in [
        (dns, "/api/dns-comparison/example.com"),
        (discovery, "/api/discovery/example.com"),
    ]:
        with patch.object(router, "compare_dns_resolvers", return_value=report):
            http, result = request(path)
        assert http == 200
        assert result["status"] == expected
        assert result["target"] == "example.com"
        assert result["cached"] is False
        assert result["checked_at"].startswith("2026-01-01")
        if expected == "unavailable":
            assert result["error"]
        else:
            assert result["error"] is None
        if expected == "partial":
            assert result["warnings"]


@pytest.mark.parametrize(
    "router,path",
    [
        (dns, "/api/dns-comparison/example.com"),
        (discovery, "/api/discovery/example.com"),
    ],
)
@pytest.mark.parametrize(
    "query,refresh", [("", False), ("?refresh=true", True), ("?refresh=false", False)]
)
def test_dns_routes_forward_refresh(router, path, query, refresh):
    with patch.object(
        router, "compare_dns_resolvers", return_value=dns_report(ips=["8.8.8.8"])
    ) as compare:
        http, body = request(path + query)
    assert http == 200
    assert body["status"] == "ok"
    compare.assert_called_once_with("example.com", refresh=refresh)


def test_dns_refresh_replaces_shared_backend_snapshot():
    with (
        patch.object(
            comparison_service, "_comparison_cache", create_comparison_cache()
        ),
        patch.object(
            comparison_service,
            "_compare_dns_resolvers",
            side_effect=[dns_report(ips=["8.8.8.8"]), dns_report(ips=["1.1.1.1"])],
        ) as compare,
    ):
        _, initial = request("/api/discovery/example.com")
        _, cached = request("/api/dns-comparison/example.com")
        _, refreshed = request("/api/dns-comparison/example.com?refresh=true")
        _, shared = request("/api/discovery/example.com")
    assert initial["data"]["public_addresses"] == ["8.8.8.8"]
    assert cached["cached"] is True
    assert refreshed["cached"] is False
    assert refreshed["data"]["unique_ipv4"] == ["1.1.1.1"]
    assert shared["cached"] is True
    assert shared["data"]["public_addresses"] == ["1.1.1.1"]
    assert compare.call_count == 2


def test_non_public_dns_addresses_do_not_become_public_targets():
    with patch.object(
        discovery, "compare_dns_resolvers", return_value=dns_report(ips=["10.0.0.1"])
    ):
        _, result = request("/api/discovery/example.com")
    assert result["status"] == "no_data"
    assert result["data"]["public_addresses"] == []
    assert result["warnings"]


@pytest.mark.parametrize(
    "router,service,path,report,expected",
    [
        (
            reputation,
            "get_virustotal_reputation",
            "/api/reputation/virustotal/example.com",
            mark_failure(
                {"status": "error"},
                S.UNAVAILABLE,
                "NOT_CONFIGURED",
                "VirusTotal API key not configured",
            ),
            "unavailable",
        ),
        (
            reputation,
            "get_virustotal_reputation",
            "/api/reputation/virustotal/example.com",
            {"status": "rate_limited", "error": "VirusTotal API quota reached"},
            "rate_limited",
        ),
        (
            reputation,
            "get_urlscan_reputation",
            "/api/reputation/urlscan/example.com",
            {"status": "no_data"},
            "no_data",
        ),
        (
            reputation,
            "get_urlhaus_reputation",
            "/api/reputation/urlhaus/example.com",
            {"status": "ok", "urls": [{"status": "online"}]},
            "ok",
        ),
        (
            reputation,
            "get_abuseipdb_reputation",
            "/api/reputation/abuseipdb/8.8.8.8",
            mark_failure(
                {"status": "error"},
                S.BLOCKED,
                "PROVIDER_ACCESS_DENIED",
                "AbuseIPDB API access denied",
            ),
            "blocked",
        ),
        (
            network,
            "get_bgp_info",
            "/api/network/bgp/8.8.8.8",
            {"status": "not_observed", "error": None},
            "no_data",
        ),
        (
            network,
            "get_network_hosting_info",
            "/api/network/hosting/8.8.8.8",
            mark_failure(
                {}, S.RATE_LIMITED, "PROVIDER_RATE_LIMIT", "IPinfo rate limit exceeded"
            ),
            "rate_limited",
        ),
        (
            domain,
            "get_ip_privacy",
            "/api/ip-privacy/8.8.8.8",
            {"is_anonymous": False, "error": None},
            "ok",
        ),
        (
            discovery,
            "get_reverse_ip",
            "/api/reverse-ip/8.8.8.8",
            {
                "error": None,
                "ip": "8.8.8.8",
                "total_found": 0,
                "total_records": None,
                "domains": [],
                "resolutions": [],
                "potentially_truncated": False,
                "next_cursor": None,
                "skipped_records": 0,
            },
            "no_data",
        ),
        (
            discovery,
            "get_cloud_storage",
            "/api/cloud-storage/example.com",
            fixture_data(
                "discovery:storage-dns",
                domain="example.com",
                hostname="example.com",
                status="incomplete",
                cname_chain=[
                    {"hostname": "example.com", "target": "storage.example.net"}
                ],
                error=None,
            ),
            "partial",
        ),
        (
            discovery,
            "get_content_discovery",
            "/api/cloud-storage/example.com/content",
            {**new_content_report("example.com"), "truncated": True},
            "partial",
        ),
        (
            discovery,
            "get_wildcard_dns",
            "/api/wildcard-dns/example.com",
            {**new_wildcard_report("example.com"), "status": "not_observed"},
            "ok",
        ),
        (
            discovery,
            "get_dangling_dns",
            "/api/dangling-dns/example.com?hostname=api.example.com",
            {
                **new_dangling_report("example.com", "api.example.com"),
                "status": "potential_dangling",
            },
            "ok",
        ),
        (
            server_side,
            "get_hsts_preload",
            "/api/server-side/hsts-preload/example.com",
            fixture_data(
                "server-side:preload",
                domain="example.com",
                status="unknown",
                error=None,
                preloaded_domain=None,
            ),
            "ok",
        ),
        (
            server_side,
            "get_security_headers",
            "/api/server-side/headers/example.com?path=/products",
            fixture_data(
                "server-side:headers",
                status="partial",
                http_status=403,
                security_headers=None,
                response_policies=None,
                summary=None,
                cookie_security=None,
                access_status="Access forbidden",
                analysis_warning="HTTP 403",
            ),
            "blocked",
        ),
        (
            server_side,
            "get_cors_analysis",
            "/api/server-side/cors/example.com",
            fixture_data(
                "server-side:cors",
                status="partial",
                probes=[
                    deepcopy(FIXTURE_DATA["server-side:cors"]["data"]["probes"][0]),
                    cors_failure_data(503),
                ],
                same_final_url=None,
            ),
            "partial",
        ),
        (
            server_side,
            "get_cors_analysis",
            "/api/server-side/cors/example.com",
            fixture_data(
                "server-side:cors",
                status="partial",
                probes=[cors_failure_data(429)],
                same_final_url=None,
            ),
            "rate_limited",
        ),
        (
            server_side,
            "get_tls_capabilities",
            "/api/server-side/tls-capabilities/example.com",
            fixture_data(
                "server-side:tls",
                status="ok",
                versions=[
                    {
                        "status": "rejected",
                        "version": "TLS 1.0",
                        "cipher": None,
                        "bits": None,
                        "reason": "Peer rejected the offered protocol version",
                    }
                ],
            ),
            "ok",
        ),
        (
            server_side,
            "get_public_documents",
            "/api/server-side/public-documents/example.com",
            fixture_data(
                "server-side:documents",
                status="ok",
                documents=[
                    {
                        "document": "robots.txt",
                        "path": "/robots.txt",
                        "chain": [],
                        "status": "missing",
                    }
                ],
            ),
            "no_data",
        ),
        (
            client_side,
            "get_page_analysis",
            "/api/client-side/example.com?scheme=http&path=/products",
            {
                **new_html_report("example.com", "http://example.com/products"),
                "error": "Page unavailable (HTTP 429)",
                "http_status": 429,
            },
            "rate_limited",
        ),
    ],
)
def test_analysis_outcomes(router, service, path, report, expected):
    with patch.object(router, service, return_value=report):
        http, result = request(path)
    assert http == 200
    assert result["status"] == expected
    if "status" in report:
        assert result["data"]["status"] == report["status"]
    if "client-side" in path:
        assert result["target"] == "http://example.com/products"


def test_verify_preserves_batch_failures():
    with patch.object(
        discovery,
        "verify_subdomains",
        return_value={
            "total_checked": 2,
            "results": [
                {
                    "domain": "api.example.com",
                    "status": "Resolved",
                    "ipv4": ["8.8.8.8"],
                    "errors": {},
                },
                {
                    "domain": "mail.example.com",
                    "status": "Timeout",
                    "errors": {"A": "Timeout"},
                },
            ],
        },
    ):
        http, result = request(
            "/api/subdomains/example.com/verify",
            method="POST",
            body={"hostnames": ["api.example.com", "mail.example.com"]},
        )
    assert http == 200 and result["status"] == "partial"
    assert result["data"]["total_checked"] == 2


def test_http_errors_use_same_envelope_without_leaking_input():
    for path, method, body, status in [
        ("/api/domain/bad", "GET", None, 400),
        ("/api/subdomains/example.com/verify", "POST", {"hostnames": []}, 422),
        ("/api/does-not-exist", "GET", None, 404),
    ]:
        http, result = request(path, method=method, body=body)
        assert http == status and result["status"] == "error" and result["data"] == {}
        assert result["target"] is None
    fake = FastAPI()
    register_exception_handlers(fake)

    @fake.get("/limit")
    def limited():
        raise HTTPException(status_code=429, detail="Provider quota reached")

    @fake.get("/failure")
    def failure():
        raise RuntimeError("private internal detail")

    assert request("/limit", application=fake)[1]["status"] == "rate_limited"
    http, result = request("/failure", application=fake)
    assert http == 500 and "private internal detail" not in json.dumps(result)


def test_every_api_route_declares_response_model_and_validation_model():
    spec = app.openapi()
    for path, methods in spec["paths"].items():
        assert path.startswith("/api/")
        for operation in methods.values():
            assert (
                "$ref"
                in operation["responses"]["200"]["content"]["application/json"][
                    "schema"
                ]
            )
            assert (
                "$ref"
                in operation["responses"]["422"]["content"]["application/json"][
                    "schema"
                ]
            )
    assert request("/api/status")[1]["status"] == "ok"
    assert request("/api/investigation-scope/shop.example.com")[1]["data"][
        "allowed_scopes"
    ] == ["shop.example.com", "example.com"]


def test_model_rejects_inconsistent_terminal_failure():
    bad = response("example.com", "Test", {})
    bad["status"] = "unavailable"
    with pytest.raises(ValidationError):
        ReportResponse.model_validate(bad)


def test_response_model_rejects_bad_dns_payload():
    with patch.object(
        dns,
        "compare_dns_resolvers",
        return_value={
            "domain": "example.com",
            "resolvers": [],
            "unique_ipv4": ["8.8.8.8"],
        },
    ):
        http, result = request("/api/dns-comparison/example.com")
    assert http == 500 and result["error"]["code"] == "INTERNAL_ERROR"


def test_dns_cache_provenance_and_timestamp():
    cache = create_comparison_cache()
    report = dns_report(ips=["8.8.8.8"])
    first = cache.get_or_fetch("example.com", lambda: report)
    second = cache.get_or_fetch(
        "example.com", lambda: pytest.fail("Unexpected new lookup")
    )
    assert first["cached"] is False and second["cached"] is True
    assert first["checked_at"] == second["checked_at"]


def test_system_negative_is_not_proof_when_public_dns_fails():
    data = dns_report(errors={"A": "Timeout", "AAAA": "Timeout"})
    data["resolvers"].append(
        {
            "resolver": "System DNS",
            "server": "System resolver",
            "errors": {"system": "No address"},
        }
    )
    assert dns_comparison_outcome(data)[0] == "unavailable"


def test_domain_keeps_registration_when_all_resolvers_fail():
    comparison = dns_report(errors={"A": "Timeout", "AAAA": "Timeout"})
    dns_data = {
        "domain": "example.com",
        "ipv4": [],
        "ipv6": [],
        "dns_records": {"A": [], "AAAA": []},
        "dns_errors": {"A": "Timeout", "AAAA": "Timeout"},
    }
    infra = {
        "ipv4": [],
        "ipv6": [],
        "public_addresses": [],
        "endpoints": [],
        "hosting": {},
        "dns_comparison": comparison,
        "total_ips": 0,
    }
    with (
        patch.object(
            domain,
            "get_domain_info",
            return_value={"registrar": "Test Registrar", "error": None},
        ),
        patch.object(domain, "get_dns_info", return_value=dns_data),
        patch.object(domain, "get_infrastructure_info", return_value=infra),
    ):
        http, result = request("/api/domain/example.com")
    assert http == 200 and result["status"] == "partial"
    assert result["data"]["registration"]["registrar"] == "Test Registrar"
    assert result["data"]["dns_address_status"] == {
        "ipv4": "unavailable",
        "ipv6": "unavailable",
    }


def test_provider_health_reports_configuration_without_credentials():
    import os

    with patch.dict(
        os.environ, {"VT_API_KEY": "synthetic-key", "URLHAUS_API_KEY": ""}, clear=True
    ):
        code, result = request("/api/reputation/provider-health")
    assert code == 200
    assert result["status"] == "ok"
    assert {row["name"]: row["configured"] for row in result["data"]["providers"]} == {
        "VirusTotal": True,
        "AbuseIPDB": False,
        "URLhaus": False,
        "urlscan.io": False,
        "ThreatFox": False,
    }
    assert "synthetic-key" not in json.dumps(result)


def test_resource_analysis_api_route_preserves_requested_scope_and_envelope():
    from services.client_side.resource_analysis import new_report

    report = new_report("example.com", "https://example.com/app", True)
    report.update(
        status="ok",
        summary={},
        inventory_complete=True,
        advisories={"source": "OSV", "status": "not_checked", "results": []},
    )
    with patch.object(
        client_side, "get_resource_analysis", return_value=report
    ) as lookup:
        http, result = request(
            "/api/client-side/resources/example.com?path=/app&scheme=https&include_third_party=true&lookup_advisories=true&refresh=true"
        )
    assert http == 200
    assert result["target"] == "https://example.com/app"
    assert result["status"] == "ok"
    lookup.assert_called_once_with("example.com", "/app", "https", True, True, True)
    assert request("/api/client-side/resources/example.com?path=//other.com")[0] >= 400
