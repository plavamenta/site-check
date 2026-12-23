"""Offline regression tests for SiteCheck's network security policy."""

import socket
import unittest
from unittest.mock import patch

from services.common.network import is_public_ip
from services.server_side import http_client


PUBLIC_IPS = (
    "8.8.8.8",
    "1.1.1.1",
    "2606:4700:4700::1111",
)

NON_PUBLIC_IPS = (
    "127.0.0.1",
    "10.0.0.1",
    "172.16.0.1",
    "192.168.1.1",
    "169.254.169.254",
    "100.64.0.1",
    "192.0.2.1",
    "224.0.0.1",
    "240.0.0.1",
    "0.0.0.0",
    "::",
    "::1",
    "fe80::1",
    "fc00::1",
    "ff02::1",
    "2001:db8::1",
    "2002:0808:0808::1",
    "2001:0000:4136:e378:8000:63bf:3fff:fdd2",
    "::ffff:127.0.0.1",
)


def dns_record(address, port=443):
    """Create a synthetic socket.getaddrinfo result."""
    if ":" in address:
        return (
            socket.AF_INET6,
            socket.SOCK_STREAM,
            socket.IPPROTO_TCP,
            "",
            (address, port, 0, 0),
        )
    return (
        socket.AF_INET,
        socket.SOCK_STREAM,
        socket.IPPROTO_TCP,
        "",
        (address, port),
    )


class OfflineTestCase(unittest.TestCase):
    def setUp(self):
        # Fail immediately if any test accidentally tries real DNS or HTTP.
        self.dns_mock = self.enterContext(
            patch.object(
                http_client.socket,
                "getaddrinfo",
                side_effect=AssertionError("Unexpected real DNS lookup"),
            )
        )
        self.connection_mock = self.enterContext(
            patch.object(
                http_client.socket,
                "create_connection",
                side_effect=AssertionError("Unexpected real connection"),
            )
        )

    def resolve_as(self, *addresses):
        self.dns_mock.side_effect = None
        self.dns_mock.return_value = [
            dns_record(address) for address in addresses
        ]


class IPClassificationTests(OfflineTestCase):
    def test_public_addresses(self):
        for address in PUBLIC_IPS:
            with self.subTest(address=address):
                self.assertTrue(is_public_ip(address))
                self.assertEqual(http_client.classify_ip(address), "Public")

    def test_non_public_addresses(self):
        for address in NON_PUBLIC_IPS:
            with self.subTest(address=address):
                self.assertFalse(is_public_ip(address))
                self.assertNotEqual(http_client.classify_ip(address), "Public")

    def test_common_public_ip_rejects_invalid_address(self):
        for address in ("", "not-an-ip", "999.1.1.1"):
            with self.subTest(address=address):
                self.assertFalse(is_public_ip(address))

    def test_classify_ip_rejects_invalid_address(self):
        with self.assertRaises(ValueError):
            http_client.classify_ip("not-an-ip")

    def test_mapped_public_ipv4_policy_is_consistent(self):
        # Public underlying IPv4 is not an exception to the mapped policy.
        address = "::ffff:8.8.8.8"
        self.assertFalse(is_public_ip(address))
        self.assertNotEqual(http_client.classify_ip(address), "Public")

    def test_shared_classifier_is_used_by_http_client(self):
        from services.common.network import classify_ip

        self.assertIs(http_client.classify_ip, classify_ip)


class DestinationValidationTests(OfflineTestCase):
    def test_allowed_destinations_and_ports(self):
        examples = (
            ("https://example.com/", "example.com", 443),
            ("http://example.com/", "example.com", 80),
            ("https://example.com:8443/", "example.com", 8443),
            ("http://example.com:8080/", "example.com", 8080),
            ("https://8.8.8.8/", "8.8.8.8", 443),
            ("https://[2606:4700:4700::1111]/", "2606:4700:4700::1111", 443),
        )

        for url, hostname, expected_port in examples:
            with self.subTest(url=url):
                parsed, port = http_client.validate_destination(url)
                self.assertEqual(parsed.hostname, hostname)
                self.assertEqual(port, expected_port)

        self.dns_mock.assert_not_called()

    def assert_blocked(self, url):
        with self.assertRaises(http_client.DestinationBlocked):
            http_client.validate_destination(url)

    def test_unsupported_schemes_and_missing_hostname(self):
        for url in (
            "file:///etc/passwd",
            "ftp://example.com/",
            "https:///missing-host",
            "example.com",
        ):
            with self.subTest(url=url):
                self.assert_blocked(url)

    def test_url_credentials_are_blocked(self):
        for url in (
            "https://user@example.com/",
            "https://user:password@example.com/",
        ):
            with self.subTest(url=url):
                self.assert_blocked(url)

    def test_private_literal_ipv4_is_blocked(self):
        for address in (
            "127.0.0.1",
            "10.0.0.1",
            "192.168.1.1",
            "169.254.169.254",
            "100.64.0.1",
        ):
            with self.subTest(address=address):
                self.assert_blocked(f"https://{address}/")

    def test_private_literal_ipv6_is_blocked(self):
        for address in ("::1", "fc00::1", "fe80::1", "::ffff:127.0.0.1"):
            with self.subTest(address=address):
                self.assert_blocked(f"https://[{address}]/")

    def test_public_mapped_ipv6_literal_is_blocked(self):
        self.assert_blocked("https://[::ffff:8.8.8.8]/")

    def test_disallowed_ports(self):
        for url in (
            "https://example.com:22/",
            "https://example.com:8080/",
            "http://example.com:443/",
        ):
            with self.subTest(url=url):
                self.assert_blocked(url)

    def test_malformed_port_is_rejected(self):
        for url in (
            "https://example.com:99999/",
            "https://example.com:notaport/",
        ):
            with self.subTest(url=url):
                # urllib.parse may raise ValueError before policy validation.
                with self.assertRaises(ValueError):
                    http_client.validate_destination(url)

    def test_allowed_https_query(self):
        parsed, port = http_client.validate_destination(
            "https://example.com/?lang=en&page=2"
        )
        self.assertEqual(parsed.query, "lang=en&page=2")
        self.assertEqual(port, 443)

    def test_http_query_is_blocked(self):
        self.assert_blocked("http://example.com/?lang=en")

    def test_unapproved_query_is_blocked(self):
        self.assert_blocked("https://example.com/?token=placeholder")

    def test_invalid_query_values_are_blocked(self):
        for url in (
            "https://example.com/?lang=en%20US",
            "https://example.com/?lang=" + "a" * 33,
            "https://example.com/?lang",
        ):
            with self.subTest(url=url):
                self.assert_blocked(url)

    def test_query_parameter_limit(self):
        query = "&".join(["page=1"] * 21)
        self.assert_blocked(f"https://example.com/?{query}")

    def test_control_characters_backslash_and_length(self):
        for url in (
            "https://example.com/\npath",
            "https://example.com/\tpath",
            "https://example.com/\x7f",
            "https://example.com/\\path",
            "https://example.com/" + "a" * 4096,
        ):
            with self.subTest(url=repr(url)):
                self.assert_blocked(url)


class DNSResolutionTests(OfflineTestCase):
    def test_public_answers_are_deduplicated(self):
        self.resolve_as("8.8.8.8", "8.8.8.8", "2606:4700:4700::1111")
        result = http_client.resolve_public_addresses("example.com", 443)
        self.assertEqual(result, ["8.8.8.8", "2606:4700:4700::1111"])

    def test_private_answer_is_blocked(self):
        self.resolve_as("192.168.1.1")
        with self.assertRaises(http_client.DestinationBlocked):
            http_client.resolve_public_addresses("example.com")

    def test_mixed_public_and_private_answers_are_blocked(self):
        self.resolve_as("8.8.8.8", "127.0.0.1")
        with self.assertRaises(http_client.DestinationBlocked) as caught:
            http_client.resolve_public_addresses("example.com")
        self.assertEqual(caught.exception.address, "127.0.0.1")

    def test_private_mapped_ipv6_answer_is_blocked(self):
        self.resolve_as("::ffff:127.0.0.1")
        with self.assertRaises(http_client.DestinationBlocked):
            http_client.resolve_public_addresses("example.com")

    def test_public_mapped_ipv6_answer_is_blocked(self):
        self.resolve_as("::ffff:8.8.8.8")
        with self.assertRaises(http_client.DestinationBlocked):
            http_client.resolve_public_addresses("example.com")

    def test_mixed_public_and_mapped_answers_are_blocked(self):
        self.resolve_as("8.8.8.8", "::ffff:8.8.8.8")
        with self.assertRaises(http_client.DestinationBlocked):
            http_client.resolve_public_addresses("example.com")

    def test_empty_dns_response_is_blocked(self):
        self.resolve_as()
        with self.assertRaises(http_client.DestinationBlocked):
            http_client.resolve_public_addresses("example.com")


if __name__ == "__main__":
    unittest.main()
