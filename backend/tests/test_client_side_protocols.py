"""Offline regression tests for protocol-independent client-side analysis."""

import ssl
import unittest
from unittest.mock import Mock, patch

from schemas.api import APIStatus as S
from services.client_side import document_client as document
from services.client_side import page_analysis as page
from services.client_side.outcomes import client_outcome
from services.common import http_client
from services.common.api_result import respond
from services.common.network import DestinationBlocked

HOST = "example.com"
HTTPS = f"https://{HOST}/"
HTTP = f"http://{HOST}/"


class DocumentProtocolTests(unittest.TestCase):
    def test_http_and_https_default_ports(self):
        for scheme, port in (("http", 80), ("https", 443)):
            with self.subTest(scheme=scheme):
                self.assertEqual(
                    document.normalize_target(HOST, f"{scheme}://{HOST}:{port}/"),
                    f"{scheme}://{HOST}/",
                )

    def test_protocol_switch_retains_hostname(self):
        self.assertEqual(document.redirect_target(HOST, HTTP, HTTPS), HTTPS)
        self.assertEqual(document.redirect_target(HOST, HTTPS, HTTP), HTTP)

    def test_out_of_scope_destinations_rejected(self):
        for target in (
            "https://example.net/",
            "http://www.example.com/",
            "http://example.com:8080/",
            "http://127.0.0.1/",
            "file:///etc/passwd",
            "http://user@example.com/",
            "http://example.com/?page=1",
        ):
            with self.subTest(target=target):
                with self.assertRaises(
                    (document.ContentUnavailable, DestinationBlocked)
                ):
                    document.redirect_target(HOST, HTTPS, target)

    def test_fetch_uses_pinned_connection_for_each_scheme(self):
        for scheme, port, connection_name in (
            ("http", 80, "PublicHTTPConnection"),
            ("https", 443, "PublicHTTPSConnection"),
        ):
            with self.subTest(scheme=scheme):
                with patch.object(
                    http_client,
                    "resolve_public_addresses",
                    return_value=["93.184.216.34"],
                ) as resolve:
                    with patch.object(http_client, connection_name) as connection:
                        response = Mock(status=200)
                        response.getheader.side_effect = lambda name, default="": {
                            "Content-Type": "text/html",
                            "Content-Encoding": "identity",
                        }.get(name, default)
                        response.read.return_value = b"<html>"
                        connection.return_value.getresponse.return_value = response
                        result = document.fetch_document(
                            HOST, f"{scheme}://{HOST}/", 512, ("text/html",)
                        )
                        self.assertEqual(result, (200, b"<html>", False, None))
                        resolve.assert_called_once_with(HOST, port)
                        connection.assert_called_once_with(HOST, "93.184.216.34", port)
                        connection.return_value.close.assert_called_once()

    def test_blocked_dns_prevents_connection(self):
        with patch.object(
            http_client,
            "resolve_public_addresses",
            side_effect=DestinationBlocked("Private address"),
        ):
            with patch.object(http_client, "PublicHTTPConnection") as connection:
                with self.assertRaises(DestinationBlocked):
                    document.fetch_document(HOST, HTTP, 512, ("text/html",))
                connection.assert_not_called()


class PageProtocolTests(unittest.TestCase):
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
        self.robots = self.enterContext(
            patch.object(page, "load_robots_policy", return_value=None)
        )
        self.fetch = self.enterContext(patch.object(page, "fetch_document"))
        self.parse = self.enterContext(
            patch.object(
                page, "analyze_html", return_value={"summary": {}, "truncated": False}
            )
        )
        self.ok = (200, b"<html></html>", False, None)

    def test_explicit_http_never_attempts_https_without_redirect(self):
        self.fetch.return_value = self.ok
        result = page.analyze_page(HOST, scheme="http")
        self.assertEqual(result["status"], "ok")
        self.assertEqual(result["start_protocol"], "HTTP")
        self.assertEqual(result["final_protocol"], "HTTP")
        self.assertIsNone(result["failure_stage"])
        self.robots.assert_called_once_with(HOST, "http")
        self.fetch.assert_called_once_with(
            HOST, HTTP, page.HTML_LIMIT, page.HTML_MEDIA_TYPES
        )

    def test_http_robots_failure_is_distinguished_from_page_failure(self):
        self.robots.side_effect = document.ContentUnavailable(
            "Robots policy unavailable (HTTP 503)"
        )
        result = page.analyze_page(HOST, scheme="http")
        self.assertEqual(result["failure_stage"], "robots")
        self.assertEqual(result["last_attempted_url"], HTTP)
        self.fetch.assert_not_called()

    def test_https_preferred(self):
        self.fetch.return_value = self.ok
        result = page.analyze_page(HOST)
        self.assertEqual(result["final_protocol"], "HTTPS")
        self.assertFalse(result["http_fallback"])
        self.robots.assert_called_once_with(HOST, "https")

    def test_http_fallback_after_connection_failure(self):
        self.fetch.side_effect = [ConnectionRefusedError(), self.ok]
        result = page.analyze_page(HOST)
        self.assertEqual(result["status"], "ok")
        self.assertEqual(result["final_protocol"], "HTTP")
        self.assertTrue(result["http_fallback"])
        self.assertEqual([c.args[1] for c in self.fetch.call_args_list], [HTTPS, HTTP])
        self.assertEqual(
            [c.args[1] for c in self.robots.call_args_list], ["https", "http"]
        )

    def test_failed_fallback_keeps_a_typed_connection_failure(self):
        self.fetch.side_effect = ConnectionRefusedError()
        result = page.analyze_page(HOST)
        self.assertTrue(result["http_fallback"])
        self.assertEqual(result["failure_stage"], "page")
        result["error"] = "The wording has changed"
        reply = respond(HTTPS, "Static HTML analysis", result, client_outcome)
        self.assertEqual(reply["status"], S.UNAVAILABLE.value)
        self.assertEqual(reply["error"]["code"], "CONNECTION_FAILED")

    def test_http_to_https_redirect(self):
        self.fetch.side_effect = [
            ConnectionRefusedError(),
            (301, None, False, HTTPS),
            self.ok,
        ]
        result = page.analyze_page(HOST)
        self.assertEqual(result["final_protocol"], "HTTPS")
        self.assertTrue(result["http_fallback"])
        self.assertEqual(result["redirect_count"], 1)

    def test_https_to_http_redirect_is_flagged(self):
        self.fetch.side_effect = [(302, None, False, HTTP), self.ok]
        result = page.analyze_page(HOST)
        self.assertEqual(result["final_protocol"], "HTTP")
        self.assertTrue(result["https_downgrade"])
        self.assertFalse(result["http_fallback"])
        self.assertEqual(
            [c.args[1] for c in self.robots.call_args_list], ["https", "http"]
        )

    def test_no_fallback_on_certificate_or_policy_failure(self):
        for error in (
            ssl.SSLCertVerificationError("Invalid certificate"),
            DestinationBlocked("Private address"),
            document.ContentUnavailable("Robots policy disallows this page"),
        ):
            with self.subTest(error=error):
                self.fetch.reset_mock()
                self.fetch.side_effect = error
                result = page.analyze_page(HOST)
                self.assertFalse(result["http_fallback"])
                self.assertIsNone(result["summary"])
                self.fetch.assert_called_once()

    def test_no_fallback_on_403(self):
        self.fetch.return_value = (403, None, False, None)
        result = page.analyze_page(HOST)
        self.assertFalse(result["http_fallback"])
        self.assertEqual(result["http_status"], 403)
        self.fetch.assert_called_once()


if __name__ == "__main__":
    unittest.main()
