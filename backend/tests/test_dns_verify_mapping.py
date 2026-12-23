from types import SimpleNamespace
from unittest.mock import patch

import dns.resolver

from services.discovery.dns_verify import verify_subdomain


def answer(value):
    return SimpleNamespace(to_text=lambda: value)


def test_public_addresses_are_classified_without_removing_dns_results():
    def resolve(hostname, record_type, **kwargs):
        if record_type == "A":
            return [answer("8.8.8.8"), answer("10.1.2.3")]
        return [answer("2001:4860::8888"), answer("fd00::1")]

    with patch("services.discovery.dns_verify.create_resolver") as create_resolver:
        create_resolver.return_value.resolve.side_effect = resolve
        result = verify_subdomain("example.com")

    assert result["status"] == "Resolved"
    assert result["ipv4"] == ["8.8.8.8", "10.1.2.3"]
    assert result["ipv6"] == ["2001:4860::8888", "fd00::1"]
    assert result["public_addresses"] == ["8.8.8.8", "2001:4860::8888"]


def test_nxdomain_has_no_public_addresses():
    with patch("services.discovery.dns_verify.create_resolver") as create_resolver:
        create_resolver.return_value.resolve.side_effect = dns.resolver.NXDOMAIN()
        result = verify_subdomain("missing.example.com")

    assert result["status"] == "NXDOMAIN"
    assert result["public_addresses"] == []


def test_private_address_remains_in_dns_results():
    def resolve(hostname, record_type, **kwargs):
        if record_type == "A":
            return [answer("192.168.1.20")]
        raise dns.resolver.NoAnswer()

    with patch("services.discovery.dns_verify.create_resolver") as create_resolver:
        create_resolver.return_value.resolve.side_effect = resolve
        result = verify_subdomain("private.example.com")

    assert result["status"] == "Resolved"
    assert result["ipv4"] == ["192.168.1.20"]
    assert result["public_addresses"] == []
