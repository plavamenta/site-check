"""Offline regression tests for server-side HTTP/HTTPS redirect analysis."""

import json
import socket
import unittest
from unittest.mock import call, patch
from urllib.parse import urlsplit

from services.common import http_client
from services.common.web_target import DEFAULT_PORTS
from services.server_side import https_redirects

HTTP = "http://example.com/"
HTTPS = "https://example.com/"


def response(url, status=200, locations=None):
    parsed = urlsplit(url)
    return {
        "url": url,
        "protocol": parsed.scheme.upper(),
        "port": parsed.port or DEFAULT_PORTS[parsed.scheme],
        "http_status": status,
        "connected_ip": "8.8.8.8",
        "headers": ({"location": locations} if locations is not None else {}),
    }


class RedirectTests(unittest.TestCase):
    def setUp(self):
        self.dns_mock = self.enterContext(
            patch.object(
                http_client.socket,
                "getaddrinfo",
                side_effect=AssertionError("Unexpected real DNS lookup"),
            )
        )
        self.enterContext(
            patch.object(
                http_client.socket,
                "create_connection",
                side_effect=AssertionError("Unexpected real connection"),
            )
        )

    def trace(self, start_url, responses):
        def fetch(url):
            if url not in responses:
                raise AssertionError(f"Unexpected HTTP request: {url}")
            value = responses[url]
            if isinstance(value, Exception):
                raise value
            return value

        with patch.object(
            https_redirects, "fetch_http_response", side_effect=fetch
        ) as mock:
            report = https_redirects.trace_redirects(start_url, {})
        return report, mock

    def test_all_supported_redirect_codes_are_followed(self):
        destination = HTTPS + "welcome"
        for code in (301, 302, 303, 307, 308):
            with self.subTest(code=code):
                report, mock = self.trace(
                    HTTPS,
                    {
                        HTTPS: response(HTTPS, code, ["/welcome"]),
                        destination: response(destination),
                    },
                )
                self.assertTrue(report["completed"])
                self.assertEqual(report["final_status"], 200)
                self.assertEqual(report["final_url"], destination)
                self.assertEqual(report["redirect_count"], 1)
                self.assertEqual(mock.call_args_list, [call(HTTPS), call(destination)])

    def test_https_upgrade_does_not_mean_hostname_change(self):
        report, _ = self.trace(
            HTTP,
            {
                HTTP: response(HTTP, 301, [HTTPS]),
                HTTPS: response(HTTPS),
            },
        )
        self.assertTrue(report["https_upgrade"])
        self.assertFalse(report["hostname_change"])
        self.assertFalse(report["downgrade"])

    def test_www_redirect_is_distinguished_from_other_host(self):
        destination = "https://www.example.com/"
        report, _ = self.trace(
            HTTPS,
            {
                HTTPS: response(HTTPS, 302, [destination]),
                destination: response(destination),
            },
        )
        self.assertTrue(report["hostname_change"])
        self.assertTrue(report["www_hostname_change"])
        self.assertFalse(report["other_hostname_change"])

    def test_other_hostname_change_is_reported(self):
        destination = "https://other.example.com/"
        report, _ = self.trace(
            HTTPS,
            {
                HTTPS: response(HTTPS, 302, [destination]),
                destination: response(destination),
            },
        )
        self.assertTrue(report["hostname_change"])
        self.assertFalse(report["www_hostname_change"])
        self.assertTrue(report["other_hostname_change"])

    def test_https_downgrade_is_reported(self):
        report, _ = self.trace(
            HTTPS,
            {
                HTTPS: response(HTTPS, 302, [HTTP]),
                HTTP: response(HTTP),
            },
        )
        self.assertTrue(report["downgrade"])
        self.assertFalse(report["https_upgrade"])

    def test_private_redirect_is_blocked_before_fetch(self):
        for destination in (
            "https://127.0.0.1/",
            "https://192.168.1.1/",
            "https://[::1]/",
        ):
            with self.subTest(destination=destination):
                report, mock = self.trace(
                    HTTPS,
                    {HTTPS: response(HTTPS, 302, [destination])},
                )
                self.assertTrue(report["blocked"])
                self.assertFalse(report["completed"])
                self.assertIsNone(report["final_url"])
                mock.assert_called_once_with(HTTPS)

    def test_unsupported_redirects_are_blocked_before_fetch(self):
        for destination in (
            "file:///etc/passwd",
            "https://example.com:22/",
            "https://example.com/?token=placeholder",
            "https://user:password@example.com/",
        ):
            with self.subTest(destination=destination):
                report, mock = self.trace(
                    HTTPS,
                    {HTTPS: response(HTTPS, 302, [destination])},
                )
                self.assertTrue(report["blocked"])
                mock.assert_called_once_with(HTTPS)

    def test_redirect_loop_does_not_fetch_again(self):
        next_url = HTTPS + "next"
        report, mock = self.trace(
            HTTPS,
            {
                HTTPS: response(HTTPS, 302, ["/next"]),
                next_url: response(next_url, 302, ["/"]),
            },
        )
        self.assertTrue(report["redirect_loop"])
        self.assertFalse(report["completed"])
        self.assertEqual(mock.call_args_list, [call(HTTPS), call(next_url)])

    def test_redirect_limit_prevents_additional_request(self):
        first = HTTPS + "1"
        second = HTTPS + "2"
        with patch.object(https_redirects, "MAX_REDIRECTS", 2):
            report, mock = self.trace(
                HTTPS,
                {
                    HTTPS: response(HTTPS, 302, ["/1"]),
                    first: response(first, 302, ["/2"]),
                    second: response(second, 302, ["/3"]),
                },
            )
        self.assertFalse(report["completed"])
        self.assertIn("limit", report["error"].lower())
        self.assertEqual(mock.call_args_list, [call(HTTPS), call(first), call(second)])

    def test_missing_or_ambiguous_location_is_not_followed(self):
        for locations in (None, [], [""], ["/one", "/two"]):
            with self.subTest(locations=locations):
                report, mock = self.trace(
                    HTTPS, {HTTPS: response(HTTPS, 302, locations)}
                )
                self.assertFalse(report["completed"])
                self.assertIn("Location", report["error"])
                mock.assert_called_once_with(HTTPS)

    def test_terminal_http_error_is_not_a_redirect(self):
        report, mock = self.trace(HTTPS, {HTTPS: response(HTTPS, 403)})
        self.assertTrue(report["completed"])
        self.assertEqual(report["final_status"], 403)
        self.assertEqual(report["redirect_count"], 0)
        mock.assert_called_once_with(HTTPS)

    def test_network_failure_is_reported_without_crash(self):
        report, _ = self.trace(HTTPS, {HTTPS: OSError("offline")})
        self.assertFalse(report["completed"])
        self.assertIsNone(report["final_status"])
        self.assertEqual(report["error"], "Unable to connect to destination")

    def test_report_redacts_query_and_reuses_https_response(self):
        destination = HTTPS + "?lang=privatevalue"
        responses = {
            HTTP: response(HTTP, 301, [HTTPS]),
            HTTPS: response(HTTPS, 302, [destination]),
            destination: response(destination),
        }
        with patch.object(
            https_redirects,
            "fetch_http_response",
            side_effect=lambda url: responses[url],
        ) as mock:
            report, _ = https_redirects.get_https_redirects("example.com")

        self.assertTrue(report["http_to_https"])
        serialized = json.dumps(report)
        self.assertNotIn("privatevalue", serialized)
        self.assertIn("REDACTED", serialized)
        self.assertEqual(
            mock.call_args_list, [call(HTTP), call(HTTPS), call(destination)]
        )

    def test_dns_is_checked_again_for_redirect_destination(self):
        # Exercise the real HTTP fetch logic, but fake DNS and connection.
        # Second hostname resolves to a private address: no connection to it.
        target = "https://redirect.example.com/"

        def fake_dns(host, port, **kwargs):
            address = "8.8.8.8" if host == "example.com" else "127.0.0.1"
            return [
                (
                    socket.AF_INET,
                    socket.SOCK_STREAM,
                    socket.IPPROTO_TCP,
                    "",
                    (address, port),
                )
            ]

        class FakeResponse:
            status = 302

            def getheaders(self):
                return [("Location", target)]

        class FakeConnection:
            address = "8.8.8.8"
            sock = None

            def connect(self):
                pass

            def request(self, method, path, headers):
                pass

            def getresponse(self):
                return FakeResponse()

            def close(self):
                pass

        self.dns_mock.side_effect = fake_dns

        with patch.object(
            http_client,
            "PublicHTTPSConnection",
            return_value=FakeConnection(),
        ) as connection:
            report = https_redirects.trace_redirects(HTTPS, {})

        self.assertTrue(report["blocked"])
        self.assertEqual(report["blocked_ip"], "127.0.0.1")
        self.assertFalse(report["completed"])
        self.assertEqual(self.dns_mock.call_count, 2)
        connection.assert_called_once_with("example.com", "8.8.8.8", 443)


if __name__ == "__main__":
    unittest.main()
