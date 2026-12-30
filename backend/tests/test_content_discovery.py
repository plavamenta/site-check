"""Offline regression tests for SiteCheck HTML cloud reference discovery."""

import json
import subprocess
import unittest
from types import SimpleNamespace
from unittest.mock import Mock, patch

from services.common import http_client
from services.common.network import DestinationBlocked
from services.discovery import content_discovery as content

HOST = "example.com"
HOME = "https://example.com/"
HTML_TYPES = ("text/html", "application/xhtml+xml")


class OfflineTestCase(unittest.TestCase):
    def setUp(self):
        # No real DNS, connections, or child process in any test.
        self.enterContext(
            patch(
                "socket.getaddrinfo",
                side_effect=AssertionError("Unexpected DNS lookup"),
            )
        )
        self.enterContext(
            patch(
                "socket.create_connection",
                side_effect=AssertionError("Unexpected connection"),
            )
        )
        self.enterContext(
            patch(
                "socket.socket.connect",
                side_effect=AssertionError("Unexpected connection"),
            )
        )
        self.enterContext(
            patch(
                "services.common.process_runner.run_process",
                side_effect=AssertionError("Unexpected subprocess"),
            )
        )


class StorageReferenceTests(OfflineTestCase):
    def test_virtual_hosted_s3_reference(self):
        result = content.storage_reference(
            "https://demo-assets.s3.eu-west-1.amazonaws.com/logo.png", HOME
        )
        self.assertEqual(
            result,
            {
                "provider": "Amazon S3",
                "bucket": "demo-assets",
                "region": "eu-west-1",
                "endpoint_type": "REST API",
                "endpoint": "demo-assets.s3.eu-west-1.amazonaws.com",
                "source": "HTML reference",
                "access_status": "not_verified",
            },
        )

    def test_s3_path_style_reference(self):
        for host in ("s3.amazonaws.com", "s3.eu-west-1.amazonaws.com"):
            with self.subTest(host=host):
                result = content.storage_reference(
                    f"https://{host}/demo-assets/logo.png", HOME
                )
                self.assertEqual(result["provider"], "Amazon S3")
                self.assertEqual(result["bucket"], "demo-assets")
                self.assertEqual(result["endpoint"], host)
                self.assertEqual(result["access_status"], "not_verified")

    def test_gcs_path_style_and_virtual_hosted_references(self):
        for url in (
            "https://storage.googleapis.com/demo-assets/logo.png",
            "https://demo-assets.storage.googleapis.com/logo.png",
        ):
            with self.subTest(url=url):
                result = content.storage_reference(url, HOME)
                self.assertEqual(result["provider"], "Google Cloud Storage")
                self.assertEqual(result["bucket"], "demo-assets")

    def test_scheme_relative_storage_reference(self):
        result = content.storage_reference(
            "//demo-assets.s3.amazonaws.com/logo.png", HOME
        )
        self.assertEqual(result["bucket"], "demo-assets")

    def test_generic_endpoint_does_not_invent_bucket_from_api_prefix(self):
        for path in (
            "",
            "/storage/v1/b",
            "/upload/storage/v1",
            "/download/x",
            "/api/v1",
        ):
            with self.subTest(path=path):
                result = content.storage_reference(
                    "https://storage.googleapis.com" + path, HOME
                )
                self.assertIsNone(result["bucket"])

    def test_query_fragment_and_object_path_are_not_returned(self):
        result = content.storage_reference(
            "https://demo-assets.s3.amazonaws.com/private-object.png"
            "?signature=synthetic-secret#fragment",
            HOME,
        )
        output = json.dumps(result)
        for value in (
            "private-object.png",
            "synthetic-secret",
            "fragment",
            "signature",
        ):
            self.assertNotIn(value, output)
        self.assertEqual(result["access_status"], "not_verified")

    def test_unsupported_and_lookalike_references_are_rejected(self):
        for url in (
            "",
            "/images/logo.png",
            "https://example.net/logo.png",
            "https://demo-assets.s3.amazonaws.com.example.net/logo.png",
            "https://user@demo-assets.s3.amazonaws.com/",
            "https://demo-assets.s3.amazonaws.com:8443/",
            "https://demo-assets.s3.amazonaws.com:bad/",
            "ftp://demo-assets.s3.amazonaws.com/logo.png",
            "javascript:void(0)",
            "data:text/plain,example",
            "https://demo-assets.s3.amazonaws.com/" + "x" * 4096,
        ):
            with self.subTest(url=url[:100]):
                self.assertIsNone(content.storage_reference(url, HOME))


class HTMLExtractionTests(OfflineTestCase):
    def test_extracts_supported_resource_attributes(self):
        html = b"""
            <img src="https://image-assets.s3.amazonaws.com/logo.png">
            <script src="//script-assets.s3.amazonaws.com/app.js"></script>
            <a href="https://storage.googleapis.com/demo-docs/file.pdf">PDF</a>
            <video poster="https://video-assets.storage.googleapis.com/poster.png"></video>
        """
        references, limited = content.extract_references(html, HOME)
        self.assertFalse(limited)
        self.assertEqual(
            {item["bucket"]: item["evidence"] for item in references},
            {
                "image-assets": "img[src]",
                "script-assets": "script[src]",
                "demo-docs": "a[href]",
                "video-assets": "video[poster]",
            },
        )

    def test_deduplicates_repeated_bucket_endpoint_references(self):
        html = b"""
            <img src="https://demo-assets.s3.amazonaws.com/one.png">
            <img src="https://demo-assets.s3.amazonaws.com/two.png">
            <a href="https://demo-assets.s3.amazonaws.com/three.png">Link</a>
        """
        references, limited = content.extract_references(html, HOME)
        self.assertEqual(len(references), 1)
        self.assertFalse(limited)

    def test_extracts_ordinary_srcset_candidates(self):
        html = b"""
            <img srcset="https://small-assets.s3.amazonaws.com/one.png 1x,
                https://large-assets.s3.amazonaws.com/two.png 2x">
        """
        references, limited = content.extract_references(html, HOME)
        self.assertEqual(
            {item["bucket"] for item in references}, {"small-assets", "large-assets"}
        )
        self.assertTrue(all(item["evidence"] == "img[srcset]" for item in references))
        self.assertFalse(limited)

    def test_text_and_unrelated_attributes_are_not_resources(self):
        html = b"""
            <p>https://demo-assets.s3.amazonaws.com/a.png</p>
            <div data-url="https://demo-assets.s3.amazonaws.com/a.png"></div>
            <script>const url = "https://demo-assets.s3.amazonaws.com/a.png";</script>
            <img src="/local.png">
        """
        self.assertEqual(content.extract_references(html, HOME), ([], False))

    def test_reference_limit_marks_result_truncated(self):
        html = "".join(
            f'<img src="https://demo-{i}.s3.amazonaws.com/a.png">'
            for i in range(content.MAX_REFERENCES + 1)
        ).encode()
        references, limited = content.extract_references(html, HOME)
        self.assertTrue(limited)
        self.assertEqual(len(references), content.MAX_REFERENCES)


class TargetValidationTests(OfflineTestCase):
    def test_normalization_preserves_approved_query_and_removes_fragment(self):
        self.assertEqual(
            content.normalize_target(HOST, "https://EXAMPLE.COM:443/page?lang=en#top"),
            "https://example.com/page?lang=en",
        )

    def test_normalization_requires_same_https_origin(self):
        for url in (
            "http://example.com/",
            "https://other.example.com/",
            "https://example.net/",
            "https://example.com:8443/",
            "https://example.com//other",
            "https://example.com/sp ace",
            "https://example.com/č",
        ):
            with self.subTest(url=url):
                with self.assertRaises(content.ContentUnavailable):
                    content.normalize_target(HOST, url)

    def test_normalization_reuses_shared_destination_policy(self):
        for url in (
            "https://user@example.com/",
            "https://example.com/?token=placeholder",
            "https://127.0.0.1/",
            "https://[::ffff:8.8.8.8]/",
        ):
            with self.subTest(url=url):
                with self.assertRaises(DestinationBlocked):
                    content.normalize_target(HOST, url)

    def test_direct_storage_endpoints_are_not_fetched(self):
        for host in (
            "demo-assets.s3.amazonaws.com",
            "s3.amazonaws.com",
            "storage.googleapis.com",
            "demo-assets.storage.googleapis.com",
        ):
            with self.subTest(host=host):
                with self.assertRaises(content.ContentUnavailable):
                    content.normalize_target(host, "https://" + host + "/")

    def test_relative_redirect_keeps_original_hostname(self):
        self.assertEqual(
            content.redirect_target(HOST, HOME, "/home?lang=en"),
            "https://example.com/home?lang=en",
        )

    def test_unsafe_redirect_locations_are_blocked(self):
        for location in (
            None,
            "",
            "//example.net/",
            "http://example.com/",
            "/path\\other",
            "/path\n",
            "/path\x7f",
            "/" + "x" * 4096,
        ):
            with self.subTest(location=repr(location)[:100]):
                with self.assertRaises(content.ContentUnavailable):
                    content.redirect_target(HOST, HOME, location)


class DocumentFetchTests(OfflineTestCase):
    def setUp(self):
        super().setUp()
        self.resolve = self.enterContext(
            patch.object(
                http_client,
                "resolve_public_addresses",
                return_value=["2606:4700:4700::1111", "8.8.8.8"],
            )
        )
        self.connection = Mock()
        self.constructor = self.enterContext(
            patch.object(
                http_client,
                "PublicHTTPSConnection",
                return_value=self.connection,
            )
        )
        self.response = self.connection.getresponse.return_value

    def fixture(self, status=200, headers=(), body=b""):
        self.response.status = status
        header_values = {name.lower(): value for name, value in headers}
        self.response.getheader.side_effect = lambda name, default=None: (
            header_values.get(name.lower(), default)
        )
        self.response.getheaders.return_value = list(headers)
        self.response.read.side_effect = lambda limit: body[:limit]

    def test_fetch_pins_public_address_and_limits_response_size(self):
        self.fixture(
            headers=(("Content-Type", "text/html; charset=utf-8"),), body=b"123456789"
        )
        result = content.fetch_document(HOST, HOME, 5, HTML_TYPES)
        self.assertEqual(result, (200, b"12345", True, None))
        self.resolve.assert_called_once_with(HOST, 443)
        self.constructor.assert_called_once_with(HOST, "8.8.8.8", 443)
        self.response.read.assert_called_once_with(6)
        self.connection.close.assert_called_once()

    def test_redirect_returns_location_without_reading_body(self):
        self.fixture(303, (("Location", "/home"),))
        self.assertEqual(
            content.fetch_document(HOST, HOME, 5, HTML_TYPES),
            (303, None, False, "/home"),
        )
        self.response.read.assert_not_called()
        self.connection.close.assert_called_once()

    def test_ambiguous_location_is_not_selected(self):
        self.fixture(302, (("Location", "/one"), ("location", "/two")))
        self.assertEqual(
            content.fetch_document(HOST, HOME, 5, HTML_TYPES), (302, None, False, None)
        )
        self.response.read.assert_not_called()

    def test_unexpected_type_encoding_and_challenge_are_rejected(self):
        for headers in (
            (("Content-Type", "application/octet-stream"),),
            (("Content-Type", "text/html"), ("Content-Encoding", "gzip")),
            (("Content-Type", "text/html"), ("CF-Mitigated", "challenge")),
        ):
            with self.subTest(headers=headers):
                self.connection.close.reset_mock()
                self.fixture(headers=headers)
                with self.assertRaises(content.ContentUnavailable):
                    content.fetch_document(HOST, HOME, 5, HTML_TYPES)
                self.response.read.assert_not_called()
                self.connection.close.assert_called_once()

    def test_private_dns_result_prevents_connection(self):
        self.resolve.side_effect = DestinationBlocked(
            "Blocked destination", "127.0.0.1"
        )
        with self.assertRaises(DestinationBlocked):
            content.fetch_document(HOST, HOME, 5, HTML_TYPES)
        self.constructor.assert_not_called()


class PageAnalysisTests(OfflineTestCase):
    def setUp(self):
        super().setUp()
        self.robots = Mock()
        self.robots.can_fetch.return_value = True
        self.robots.crawl_delay.return_value = None
        self.robots.request_rate.return_value = None
        self.enterContext(
            patch.object(content, "load_robots_policy", return_value=self.robots)
        )
        self.fetch = self.enterContext(patch.object(content, "fetch_document"))
        self.extract = self.enterContext(
            patch.object(content, "extract_references", return_value=([], False))
        )

    def test_same_host_redirect_rechecks_robots_and_parses_final_page(self):
        self.fetch.side_effect = [
            (303, None, False, "/home"),
            (200, b"<html></html>", False, None),
        ]
        report = content.analyze_page(HOST)
        self.assertEqual(report["status"], "no_reference")
        self.assertEqual(report["redirect_count"], 1)
        self.assertEqual(report["http_status"], 200)
        self.extract.assert_called_once_with(b"<html></html>", HOME + "home")
        self.assertEqual(
            [entry.args[0] for entry in self.robots.can_fetch.call_args_list],
            [HOME, HOME + "home"],
        )

    def test_robots_disallowed_redirect_is_not_fetched(self):
        self.fetch.return_value = (302, None, False, "/restricted")
        self.robots.can_fetch.side_effect = [True, False]
        report = content.analyze_page(HOST)
        self.assertEqual(report["status"], "incomplete")
        self.assertIn("Robots policy disallows", report["error"])
        self.fetch.assert_called_once()
        self.extract.assert_not_called()

    def test_cross_host_redirect_is_not_fetched(self):
        self.fetch.return_value = (302, None, False, "https://example.net/")
        report = content.analyze_page(HOST)
        self.assertEqual(report["status"], "incomplete")
        self.assertIn("outside", report["error"])
        self.fetch.assert_called_once()

    def test_redirect_loop_is_stopped(self):
        self.fetch.return_value = (302, None, False, "/")
        report = content.analyze_page(HOST)
        self.assertEqual(report["error"], "Page redirect loop detected")
        self.fetch.assert_called_once()

    def test_redirect_hop_limit_is_enforced(self):
        self.fetch.side_effect = [
            (302, None, False, f"/hop-{i}") for i in range(content.MAX_REDIRECTS + 1)
        ]
        report = content.analyze_page(HOST)
        self.assertEqual(report["error"], "Page redirect limit reached")
        self.assertEqual(self.fetch.call_count, content.MAX_REDIRECTS + 1)

    def test_truncated_html_without_references_is_incomplete(self):
        self.fetch.return_value = (200, b"<html>", True, None)
        report = content.analyze_page(HOST)
        self.assertEqual(report["status"], "incomplete")
        self.assertTrue(report["truncated"])

    def test_http_error_not_treated_as_no_reference(self):
        self.fetch.return_value = (403, None, False, None)
        report = content.analyze_page(HOST)
        self.assertEqual(report["status"], "incomplete")
        self.assertEqual(report["http_status"], 403)
        self.extract.assert_not_called()


class WorkerTests(OfflineTestCase):
    def setUp(self):
        super().setUp()
        self.workers = Mock()
        self.workers.acquire.return_value = True
        self.enterContext(patch.object(content, "WORKERS", self.workers))
        self.run = self.enterContext(
            patch.object(content.process_runner, "run_process")
        )

    def test_busy_worker_returns_without_starting_process(self):
        self.workers.acquire.return_value = False
        report = content.get_content_discovery(HOST)
        self.assertEqual(report["status"], "incomplete")
        self.assertIn("busy", report["error"])
        self.run.assert_not_called()
        self.workers.release.assert_not_called()

    def test_worker_timeout_releases_slot(self):
        self.run.side_effect = subprocess.TimeoutExpired("synthetic-worker", 20)
        report = content.get_content_discovery(HOST)
        self.assertEqual(report["error"], "Content discovery timed out")
        self.workers.release.assert_called_once()

    def test_worker_result_must_match_requested_hostname(self):
        bad_result = content.new_report("other.example.com")
        self.run.return_value = SimpleNamespace(
            returncode=0,
            stdout=content.RESULT_PREFIX
            + content.process_runner.encode_worker_result(bad_result),
        )
        report = content.get_content_discovery(HOST)
        self.assertEqual(report["error"], "Content discovery worker failed")
        self.workers.release.assert_called_once()


if __name__ == "__main__":
    unittest.main()
