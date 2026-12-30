"""No live IPinfo calls are made by these tests."""

import unittest
from unittest.mock import patch

from services.common import ipinfo
from services.common.ttl_cache import TTLCache
from services.domain import hosting_summary
from services.network import hosting_info as hosting


class NetworkHostingTests(unittest.TestCase):
    def setUp(self):
        self.cache = patch.object(
            ipinfo,
            "CACHE",
            TTLCache(
                ttl=900, max_entries=16, cacheable=lambda report: not report["error"]
            ),
        )
        self.cache.start()
        self.addCleanup(self.cache.stop)
        env = patch.dict("os.environ", {"IPINFO_TOKEN": "test-key"})
        env.start()
        self.addCleanup(env.stop)

    def test_public_result_and_cache(self):
        with patch.object(
            ipinfo,
            "fetch_ip_details",
            return_value={
                **ipinfo.new_report("8.8.8.8"),
                "provider": "Example Provider",
                "asn": "AS64500",
            },
        ) as lookup:
            report = hosting.get_network_hosting_info("8.8.8.8")
            self.assertEqual(report["provider"], "Example Provider")
            self.assertEqual(report["asn"], "AS64500")
            self.assertIsNone(report["error"])
            self.assertFalse(report["cached"])
            self.assertEqual(
                hosting.get_network_hosting_info("8.8.8.8"), {**report, "cached": True}
            )
            self.assertEqual(lookup.call_count, 1)
            self.assertEqual(
                hosting_summary.get_hosting_info(["8.8.8.8"])["providers"],
                ["Example Provider"],
            )
            self.assertEqual(lookup.call_count, 1)

    def test_domain_then_network_reuses_observation(self):
        with patch.object(
            ipinfo,
            "fetch_ip_details",
            return_value={
                **ipinfo.new_report("8.8.4.4"),
                "provider": "Example Provider",
                "asn": "AS64500",
            },
        ) as lookup:
            domain = hosting_summary.get_hosting_info(["8.8.4.4"])
            self.assertNotIn("cached", domain["ip_details"][0])
            self.assertNotIn("checked_at", domain["ip_details"][0])
            network = hosting.get_network_hosting_info("8.8.4.4")
            self.assertTrue(network["cached"])
            self.assertEqual(lookup.call_count, 1)

    def test_shared_cache_not_reused_after_credential_changes(self):
        with patch.object(
            ipinfo,
            "fetch_ip_details",
            return_value={
                **ipinfo.new_report("8.8.8.8"),
                "provider": "Example Provider",
            },
        ) as lookup:
            hosting_summary.get_hosting_info(["8.8.8.8"])
            with patch.dict("os.environ", {"IPINFO_TOKEN": "changed-key"}):
                report = hosting.get_network_hosting_info("8.8.8.8")
            self.assertFalse(report["cached"])
            self.assertEqual(lookup.call_count, 2)

    def test_ipv6_cache_is_canonical(self):
        address = "2001:4860:4860::8888"
        with patch.object(
            ipinfo,
            "fetch_ip_details",
            return_value={
                **ipinfo.new_report(address),
                "provider": "Example Provider",
            },
        ) as lookup:
            domain = hosting_summary.get_hosting_info(["2001:4860:4860:0:0:0:0:8888"])
            self.assertEqual(
                domain["ip_details"][0]["ip"], "2001:4860:4860:0:0:0:0:8888"
            )
            self.assertTrue(hosting.get_network_hosting_info(address)["cached"])
            lookup.assert_called_once_with(address, "test-key")

    def test_non_public_is_rejected_without_provider_request(self):
        with patch.object(hosting, "get_ip_details") as lookup:
            for address in ["127.0.0.1", "10.0.0.1", "::1", "::ffff:8.8.8.8"]:
                with self.subTest(address=address), self.assertRaises(ValueError):
                    hosting.get_network_hosting_info(address)
            lookup.assert_not_called()

    def test_failed_result_is_not_cached(self):
        with patch.object(
            ipinfo,
            "fetch_ip_details",
            return_value={
                **ipinfo.new_report("8.8.8.8"),
                "error": "Rate limited",
            },
        ) as lookup:
            self.assertEqual(
                hosting.get_network_hosting_info("8.8.8.8")["error"], "Rate limited"
            )
            hosting.get_network_hosting_info("8.8.8.8")
            self.assertEqual(lookup.call_count, 2)

    def test_mismatched_ip_not_attached(self):
        with patch.object(
            hosting,
            "get_ip_details",
            return_value={
                "ip": "1.1.1.1",
                "provider": "Other IP",
                "asn": "AS64501",
            },
        ):
            report = hosting.get_network_hosting_info("8.8.8.8")
            self.assertIsNone(report["provider"])
            self.assertIsNone(report["asn"])
            self.assertTrue(report["error"])

    def test_invalid_provider_payload_is_reported(self):
        with patch.object(
            hosting, "get_ip_details", side_effect=AttributeError("invalid payload")
        ):
            report = hosting.get_network_hosting_info("8.8.8.8")
            self.assertTrue(report["error"])
