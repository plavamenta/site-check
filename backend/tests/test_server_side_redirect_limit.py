"""Check the shared ten-redirect limit with offline response fixtures."""
import unittest
from unittest.mock import patch

from services.server_side import https_redirects


URL = "https://example.com/"


def response(url, status, location=None):
    return {
        "url": url,
        "http_status": status,
        "protocol": "HTTPS",
        "port": 443,
        "connected_ip": "8.8.8.8",
        "headers": {"location": [location]} if location else {},
    }


class RedirectLimitTests(unittest.TestCase):
    def test_ten_redirects_can_complete(self):
        self.assertEqual(https_redirects.MAX_REDIRECTS, 10)
        responses = [
            response(URL + (str(i) if i else ""), 302, f"/{i + 1}")
            for i in range(10)
        ] + [response(URL + "10", 200)]

        with patch.object(https_redirects, "fetch_http_response",
                          side_effect=responses) as fetch:
            report = https_redirects.trace_redirects(URL, {})

        self.assertTrue(report["completed"])
        self.assertEqual(report["redirect_count"], 10)
        self.assertEqual(report["redirects_observed"], 10)
        self.assertEqual(fetch.call_count, 11)

    def test_eleventh_redirect_is_observed_but_not_followed(self):
        responses = [
            response(URL + (str(i) if i else ""), 302, f"/{i + 1}")
            for i in range(11)
        ]

        with patch.object(https_redirects, "fetch_http_response",
                          side_effect=responses) as fetch:
            report = https_redirects.trace_redirects(URL, {})

        self.assertFalse(report["completed"])
        self.assertEqual(report["redirect_count"], 10)
        self.assertEqual(report["redirects_observed"], 11)
        self.assertIn("limit", report["error"].lower())
        self.assertEqual(fetch.call_count, 11)
        self.assertEqual(report["chain"][-1]["redirect_to"], URL + "11")


if __name__ == "__main__":
    unittest.main()
