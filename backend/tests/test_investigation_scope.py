import json
from types import SimpleNamespace
from unittest.mock import patch

import pytest
from fastapi import HTTPException

from routers import discovery
from services.common.investigation_scope import describe_scope
from services.discovery import subdomains


def test_nested_target_has_explicit_scope_options():
    report = discovery.investigation_scope("SHOP.Example.com.")
    assert report["status"] == "ok"
    assert report["data"] == {
        "target_hostname": "shop.example.com",
        "registered_domain": "example.com",
        "default_scope": "shop.example.com",
        "allowed_scopes": ["shop.example.com", "example.com"],
    }
    assert describe_scope("example.com")["allowed_scopes"] == ["example.com"]


def test_multilabel_and_private_suffix_boundaries():
    assert describe_scope("shop.example.co.uk")["registered_domain"] == "example.co.uk"
    assert describe_scope("app.tenant.github.io")["allowed_scopes"] == [
        "app.tenant.github.io",
        "tenant.github.io",
    ]
    with pytest.raises(HTTPException) as error:
        discovery.investigation_scope("github.io")
    assert error.value.status_code == 400


def test_subfinder_uses_the_exact_scope():
    fake_data = subdomains.parse_subfinder_output(
        json.dumps({"host": "api.shop.example.com", "sources": ["test"]}),
        "shop.example.com",
    )
    fake_data["snapshot_id"] = "a" * 32
    with patch.object(
        subdomains, "get_or_run_subfinder", return_value=fake_data
    ) as scan:
        envelope = discovery.subdomain_info("shop.example.com")
        assert envelope["status"] == "ok"
        report = envelope["data"]
        assert scan.call_args.args[0] == "shop.example.com"
        assert report["domain"] == "shop.example.com"
        assert report["registered_domain"] == "example.com"
        assert report["recursive"] is True
        assert report["subdomains"] == ["api.shop.example.com"]


@pytest.mark.parametrize(
    "scope,recursive", [("shop.example.com", True), ("example.com", False)]
)
def test_subfinder_command_and_output_are_scoped(scope, recursive):
    raw = "\n".join(
        json.dumps({"host": hostname, "sources": ["test"]})
        for hostname in [
            "api.shop.example.com",
            "shop.example.com",
            "mail.example.com",
            "notexample.com",
            "evil.example.net",
        ]
    )
    with patch.object(
        subdomains.process_runner,
        "run_process",
        return_value=SimpleNamespace(stdout=raw, returncode=0),
    ) as run:
        result = subdomains.run_subfinder(scope)
        cmd = run.call_args.args[0]
        assert cmd[cmd.index("-d") + 1] == scope
        assert ("-recursive" in cmd) == recursive
        assert all(name.endswith("." + scope) for name in result["subdomains"])
        if recursive:
            assert result["subdomains"] == ["api.shop.example.com"]


@pytest.mark.parametrize(
    "hostname",
    [
        "mail.example.com",
        "example.com",
        "notshop.example.com",
        "api.shop.example.com.evil.net",
        "shop.example.com",
    ],
)
def test_verify_rejects_out_of_scope_and_apex(hostname):
    request = discovery.DNSVerificationRequest(hostnames=[hostname])
    with patch.object(discovery, "verify_subdomains") as verify:
        with pytest.raises(HTTPException) as err:
            discovery.verify_subdomain_dns("shop.example.com", request)
        assert err.value.status_code == 400
        verify.assert_not_called()


def test_verify_allows_descendant_or_explicit_registered_scope():
    with patch.object(discovery, "verify_subdomains") as verify:
        discovery.verify_subdomain_dns(
            "shop.example.com",
            discovery.DNSVerificationRequest(hostnames=["api.shop.example.com"]),
        )
        verify.assert_called_with(["api.shop.example.com"])
        discovery.verify_subdomain_dns(
            "example.com",
            discovery.DNSVerificationRequest(hostnames=["mail.example.com"]),
        )
        verify.assert_called_with(["mail.example.com"])


@pytest.mark.parametrize(
    "route,service",
    [
        (discovery.cloud_storage_lookup, "get_cloud_storage"),
        (discovery.cloud_content_lookup, "get_content_discovery"),
        (discovery.dangling_dns_lookup, "get_dangling_dns"),
    ],
)
def test_hostname_checks_respect_the_selected_scope(route, service):
    with patch.object(discovery, service) as lookup:
        with pytest.raises(HTTPException):
            route("shop.example.com", "mail.example.com")
        lookup.assert_not_called()
        route("shop.example.com", "api.shop.example.com")
        lookup.assert_called_once()
