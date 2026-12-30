"""Selected scheme and cache isolation, using synthetic HTTP responses only."""

import unittest
from unittest.mock import patch
from urllib.parse import urlsplit

from services.common.ttl_cache import TTLCache
from services.server_side import https_redirects, security_headers

HOST = "example.com"
PATH = "/products"
HTTP = f"http://{HOST}{PATH}"
HTTPS = f"https://{HOST}{PATH}"


def response(url, status=200, headers=None):
    scheme = urlsplit(url).scheme
    return {
        "url": url,
        "protocol": scheme.upper(),
        "port": 80 if scheme == "http" else 443,
        "http_status": status,
        "headers": headers or {},
        "connected_ip": "93.184.216.34",
    }


class SelectedEntryTests(unittest.TestCase):
    def setUp(self):
        self.enterContext(
            patch("socket.getaddrinfo", side_effect=AssertionError("Unexpected DNS"))
        )
        self.enterContext(
            patch(
                "socket.create_connection",
                side_effect=AssertionError("Unexpected connection"),
            )
        )

    def test_http_only_endpoint_returns_full_selected_response(self):
        http = response(
            HTTP,
            headers={
                "content-security-policy": ["default-src 'none'"],
                "cache-control": ["no-store"],
                "server": ["nginx"],
                "set-cookie": ["session=sample; Path=/; HttpOnly"],
            },
        )
        with patch.object(
            https_redirects,
            "fetch_http_response",
            side_effect=[http, OSError("HTTPS unavailable")],
        ):
            report = security_headers._fetch_security_headers(HOST, PATH, scheme="http")
        self.assertEqual(report["status"], "ok")
        self.assertEqual(report["requested_url"], HTTP)
        self.assertEqual(report["url"], HTTP)
        self.assertEqual(report["response_scheme"], "http")
        self.assertEqual(report["http_status"], 200)
        self.assertFalse(report["https_redirects"]["https_available"])
        self.assertFalse(report["https_redirects"]["http_to_https"])
        self.assertEqual(
            report["response_policies"]["cache_control"]["status"], "observed"
        )
        self.assertIsNotNone(report["cookie_security"])
        headers = {h["name"]: h for h in report["security_headers"]}
        self.assertEqual(headers["Content-Security-Policy"]["status"], "Present")
        self.assertEqual(
            headers["Strict-Transport-Security"]["status"], "Not applicable"
        )
        self.assertEqual(report["summary"]["not_applicable"], 1)

    def test_https_selection_does_not_silently_display_http_headers(self):
        with patch.object(
            https_redirects,
            "fetch_http_response",
            side_effect=[response(HTTP), OSError("HTTPS unavailable")],
        ):
            report = security_headers._fetch_security_headers(
                HOST, PATH, scheme="https"
            )
        self.assertEqual(report["status"], "partial")
        self.assertEqual(report["requested_url"], HTTPS)
        self.assertIsNone(report["security_headers"])
        self.assertIn("select an HTTP URL", report["analysis_warning"])

    def test_http_upgrade_can_analyze_https_final_response(self):
        with patch.object(
            https_redirects,
            "fetch_http_response",
            side_effect=[
                response(HTTP, 301, {"location": [HTTPS]}),
                response(
                    HTTPS, headers={"strict-transport-security": ["max-age=31536000"]}
                ),
            ],
        ):
            report = security_headers._fetch_security_headers(HOST, PATH, scheme="http")
        self.assertEqual(report["status"], "ok")
        self.assertEqual(report["requested_scheme"], "http")
        self.assertEqual(report["response_scheme"], "https")
        self.assertEqual(report["url"], HTTPS)

    def test_http_and_https_same_path_have_distinct_cache_entries(self):
        cache = TTLCache(
            ttl=1200, max_entries=10, cacheable=lambda r: r["status"] == "ok"
        )

        def fetch(domain, path, scheme="https"):
            return {"status": "ok", "requested_scheme": scheme}

        with (
            patch.object(security_headers, "CACHE", cache),
            patch.object(
                security_headers, "_fetch_security_headers", side_effect=fetch
            ) as mock,
        ):
            http = security_headers.get_security_headers(HOST, path=PATH, scheme="http")
            https = security_headers.get_security_headers(
                HOST, path=PATH, scheme="https"
            )
            self.assertEqual(http["requested_scheme"], "http")
            self.assertEqual(https["requested_scheme"], "https")
            self.assertFalse(http["cached"])
            self.assertFalse(https["cached"])
            self.assertTrue(
                security_headers.get_security_headers(HOST, path=PATH, scheme="http")[
                    "cached"
                ]
            )
            self.assertEqual(mock.call_count, 2)

    def test_selected_http_error_stays_unavailable(self):
        with patch.object(
            https_redirects,
            "fetch_http_response",
            side_effect=[response(HTTP, 403), response(HTTPS)],
        ):
            report = security_headers._fetch_security_headers(HOST, PATH, scheme="http")
        self.assertEqual(report["http_status"], 403)
        self.assertEqual(report["status"], "partial")
        self.assertIsNone(report["security_headers"])
