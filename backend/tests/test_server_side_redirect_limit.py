"""Check the shared five-redirect limit with offline response fixtures."""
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
    def test_five_redirects_can_complete(self):
        self.assertEqual(https_redirects.MAX_REDIRECTS, 5)
        responses = [
            response(URL + (str(i) if i else ""), 302, f"/{i + 1}")
            for i in range(5)
        ] + [response(URL + "5", 200)]

        with patch.object(https_redirects, "fetch_http_response",
                          side_effect=responses) as fetch:
            report = https_redirects.trace_redirects(URL, {})

        self.assertTrue(report["completed"])
        self.assertEqual(report["redirect_count"], 5)
        self.assertEqual(report["redirects_observed"], 5)
        self.assertEqual(fetch.call_count, 6)

    def test_sixth_redirect_is_observed_but_not_followed(self):
        responses = [
            response(URL + (str(i) if i else ""), 302, f"/{i + 1}")
            for i in range(6)
        ]

        with patch.object(https_redirects, "fetch_http_response",
                          side_effect=responses) as fetch:
            report = https_redirects.trace_redirects(URL, {})

        self.assertFalse(report["completed"])
        self.assertEqual(report["redirect_count"], 5)
        self.assertEqual(report["redirects_observed"], 6)
        self.assertIn("limit", report["error"].lower())
        self.assertEqual(fetch.call_count, 6)
        self.assertEqual(report["chain"][-1]["redirect_to"], URL + "6")


if __name__ == "__main__":
    unittest.main()
