import unittest
from unittest.mock import Mock, patch

import requests

from services.network import bgp_info as bgp

IP = "8.8.8.8"
IPV6 = "2001:4860::8888"


def payload(prefix, asns):
    return {"status": "ok", "data": {"prefix": prefix, "asns": asns}}


class BGPInfoTests(unittest.TestCase):
    def test_ipv4_prefix(self):
        report = bgp.parse_network_info(IP, payload("8.8.8.0/24", ["15169"]))
        self.assertEqual(report["status"], "observed")
        self.assertEqual(report["prefix"], "8.8.8.0/24")
        self.assertEqual(report["prefix_length"], 24)
        self.assertEqual(report["address_count"], "256")
        self.assertEqual(report["origin_asns"], ["AS15169"])

    def test_ipv6_prefix(self):
        report = bgp.parse_network_info(IPV6, payload("2001:4860::/32", [15169]))
        self.assertEqual(report["address_family"], 6)
        self.assertEqual(report["address_count"], str(2**96))
        self.assertEqual(report["origin_asns"], ["AS15169"])

    def test_multiple_origin_asns(self):
        report = bgp.parse_network_info(
            IP, payload("8.8.8.0/24", [15169, "AS3356", "15169"])
        )
        self.assertEqual(report["origin_asns"], ["AS3356", "AS15169"])

    def test_explicit_no_data(self):
        for prefix in (None, ""):
            with self.subTest(prefix=prefix):
                report = bgp.parse_network_info(IP, payload(prefix, []))
                self.assertEqual(report["status"], "not_observed")
                self.assertIsNone(report["prefix"])

    def test_inconsistent_prefix_rejected(self):
        for prefix in ("1.1.1.0/24", "2001:4860::/32", "not-a-prefix", "8.8.8.8"):
            with self.subTest(prefix=prefix), self.assertRaises(ValueError):
                bgp.parse_network_info(IP, payload(prefix, [15169]))

    def test_bad_asns_rejected(self):
        for values in ("AS15169", [True], ["abc"], [0], [-1], [4294967296]):
            with self.subTest(values=values), self.assertRaises(ValueError):
                bgp.normalize_asns(values)

    def test_incomplete_routing_data(self):
        for data in (
            payload(None, [15169]),
            payload("8.8.8.0/24", []),
            {"status": "ok", "data": {}},
        ):
            with self.subTest(data=data), self.assertRaises(ValueError):
                bgp.parse_network_info(IP, data)

    def test_api_error_is_not_no_data(self):
        report = bgp.parse_network_info(IP, {"status": "error"})
        self.assertEqual(report["status"], "unavailable")
        self.assertTrue(report["error"])

    @patch.object(bgp.provider_http, "get")
    def test_fixed_endpoint_and_request_options(self, get):
        get.return_value = Mock(
            status_code=200, json=Mock(return_value=payload("8.8.8.0/24", [15169]))
        )
        self.assertEqual(bgp.fetch_bgp_info(IP)["status"], "observed")
        get.assert_called_once_with(
            bgp.RIPESTAT_URL,
            params={"resource": IP, "sourceapp": "sitecheck"},
            headers={"Accept": "application/json"},
            timeout=(3, 6),
            allow_redirects=False,
        )

    @patch.object(bgp.provider_http, "get")
    def test_rate_limit_and_redirect(self, get):
        for code in (429, 302, 500):
            with self.subTest(code=code):
                get.return_value = Mock(status_code=code)
                result = bgp.fetch_bgp_info(IP)
                self.assertEqual(result["status"], "unavailable")
                self.assertTrue(result["error"])
                get.return_value.json.assert_not_called()

    @patch.object(bgp.provider_http, "get", side_effect=requests.Timeout)
    def test_timeout(self, get):
        report = bgp.fetch_bgp_info(IP)
        self.assertEqual(report["status"], "unavailable")
        self.assertIn("timed out", report["error"])

    @patch.object(bgp.provider_http, "get")
    def test_malformed_json(self, get):
        get.return_value = Mock(status_code=200, json=Mock(side_effect=ValueError))
        report = bgp.fetch_bgp_info(IP)
        self.assertEqual(report["status"], "unavailable")
        self.assertIn("Invalid", report["error"])

    @patch.object(bgp, "fetch_bgp_info")
    def test_private_and_invalid_ips_never_queried(self, fetch):
        for ip in ("127.0.0.1", "10.1.2.3", "::1", "::ffff:8.8.8.8", "example.com"):
            with self.subTest(ip=ip), self.assertRaises(ValueError):
                bgp.get_bgp_info(ip)
        fetch.assert_not_called()

    def test_success_cached_and_errors_not_cached(self):
        cache = bgp.TTLCache(
            ttl=900, max_entries=10, cacheable=lambda item: item["status"] == "observed"
        )
        with (
            patch.object(bgp, "CACHE", cache),
            patch.object(
                bgp,
                "fetch_bgp_info",
                side_effect=[{"status": "unavailable"}, {"status": "observed"}],
            ) as fetch,
        ):
            self.assertEqual(bgp.get_bgp_info(IP)["status"], "unavailable")
            self.assertEqual(bgp.get_bgp_info(IP)["status"], "observed")
            self.assertEqual(bgp.get_bgp_info(IP)["status"], "observed")
            self.assertEqual(fetch.call_count, 2)
