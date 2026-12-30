"""Test captured CNAME evidence without live DNS queries."""

import unittest
from types import SimpleNamespace
from unittest.mock import patch

import dns.exception
import dns.resolver

from services.discovery.dns_verify import verify_subdomain


class FakeAnswer(list):
    def __init__(self, values, hops):
        super().__init__(
            SimpleNamespace(to_text=lambda value=value: value) for value in values
        )
        self.chaining_result = SimpleNamespace(
            cnames=[FakeRRset(owner, target) for owner, target in hops]
        )


class FakeRRset(list):
    def __init__(self, owner, target):
        super().__init__([SimpleNamespace(target=target)])
        self.name = owner


class DNSAliasTests(unittest.TestCase):
    def test_capture_only_hops_from_existing_address_queries(self):
        def resolve(hostname, record_type, **kwargs):
            self.assertEqual(hostname, "www.example.com")
            if record_type == "A":
                return FakeAnswer(
                    ["8.8.8.8"],
                    [
                        ("WWW.Example.COM.", "Example.Cloudfront.NET."),
                    ],
                )
            return FakeAnswer(
                ["2001:4860::8888"],
                [
                    ("www.example.com.", "dualstack.example.cloudfront.net."),
                ],
            )

        with patch("services.discovery.dns_verify.create_resolver") as create:
            create.return_value.resolve.side_effect = resolve
            report = verify_subdomain("www.example.com")
            self.assertEqual(create.return_value.resolve.call_count, 2)

        self.assertEqual(report["status"], "Resolved")
        self.assertEqual(
            report["dns_aliases"],
            [
                {
                    "record_type": "A",
                    "hostname": "www.example.com",
                    "target": "example.cloudfront.net",
                },
                {
                    "record_type": "AAAA",
                    "hostname": "www.example.com",
                    "target": "dualstack.example.cloudfront.net",
                },
            ],
        )
        self.assertEqual(report["public_addresses"], ["8.8.8.8", "2001:4860::8888"])

    def test_no_answer_and_nxdomain_have_no_alias_evidence(self):
        with patch("services.discovery.dns_verify.create_resolver") as create:
            create.return_value.resolve.side_effect = dns.resolver.NXDOMAIN()
            report = verify_subdomain("www.example.com")
        self.assertEqual(report["dns_aliases"], [])
        self.assertEqual(report["status"], "NXDOMAIN")

    def test_partial_dns_error_does_not_drop_successful_aliases(self):
        def resolve(hostname, record_type, **kwargs):
            if record_type == "A":
                return FakeAnswer(
                    ["8.8.8.8"],
                    [
                        ("www.example.com.", "app.azurefd.net."),
                    ],
                )
            raise dns.exception.Timeout()

        with patch("services.discovery.dns_verify.create_resolver") as create:
            create.return_value.resolve.side_effect = resolve
            report = verify_subdomain("www.example.com")
        self.assertEqual(report["status"], "Resolved")
        self.assertEqual(len(report["dns_aliases"]), 1)
        self.assertEqual(report["errors"]["AAAA"], "Timeout")
