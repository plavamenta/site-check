"""No live IPinfo calls are made by these tests."""
import unittest
from unittest.mock import patch

from services.common.ttl_cache import TTLCache
from services.network import hosting_info as hosting


class NetworkHostingTests(unittest.TestCase):
    def setUp(self):
        self.cache = patch.object(hosting, "CACHE", TTLCache(
            ttl=900, max_entries=16, cacheable=lambda report: not report["error"]
        ))
        self.cache.start()
        self.addCleanup(self.cache.stop)

    def test_public_result_and_cache(self):
        with patch.object(hosting, "get_ip_details", return_value={
            "ip": "8.8.8.8", "provider": "Example Provider",
            "asn": "AS64500", "error": None,
        }) as lookup:
            report = hosting.get_network_hosting_info("8.8.8.8")
            self.assertEqual(report["provider"], "Example Provider")
            self.assertEqual(report["asn"], "AS64500")
            self.assertIsNone(report["error"])
            self.assertFalse(report["cached"])
            self.assertEqual(hosting.get_network_hosting_info("8.8.8.8"), {**report, "cached": True})
            self.assertEqual(lookup.call_count, 1)

    def test_non_public_is_rejected_without_provider_request(self):
        with patch.object(hosting, "get_ip_details") as lookup:
            for address in ["127.0.0.1", "10.0.0.1", "::1", "::ffff:8.8.8.8"]:
                with self.subTest(address=address), self.assertRaises(ValueError):
                    hosting.get_network_hosting_info(address)
            lookup.assert_not_called()

    def test_failed_result_is_not_cached(self):
        with patch.object(hosting, "get_ip_details", return_value={
            "ip": "8.8.8.8", "provider": None, "asn": None, "error": "Rate limited",
        }) as lookup:
            self.assertEqual(
                hosting.get_network_hosting_info("8.8.8.8")["error"], "Rate limited"
            )
            hosting.get_network_hosting_info("8.8.8.8")
            self.assertEqual(lookup.call_count, 2)

    def test_mismatched_ip_not_attached(self):
        with patch.object(hosting, "get_ip_details", return_value={
            "ip": "1.1.1.1", "provider": "Other IP", "asn": "AS64501",
        }):
            report = hosting.get_network_hosting_info("8.8.8.8")
            self.assertIsNone(report["provider"])
            self.assertIsNone(report["asn"])
            self.assertTrue(report["error"])

    def test_invalid_provider_payload_is_reported(self):
        with patch.object(hosting, "get_ip_details", side_effect=AttributeError("invalid payload")):
            report = hosting.get_network_hosting_info("8.8.8.8")
            self.assertTrue(report["error"])
