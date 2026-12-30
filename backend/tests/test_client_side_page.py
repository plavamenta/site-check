"""Offline regression tests for page retrieval, worker, cache and API route."""

import subprocess
import unittest
from types import SimpleNamespace
from unittest.mock import Mock, patch

from fastapi import HTTPException

from routers import client_side
from services.client_side import page_analysis as page
from services.common.network import DestinationBlocked
from services.common.ttl_cache import TTLCache

HOST = "example.com"
HOME = "https://example.com/"


def parsed_result(limited=False):
    return {
        "page_url": HOME,
        "summary": {"script_tags": 1},
        "scripts": [{"kind": "inline"}],
        "external_hosts": [],
        "mixed_content": [],
        "forms": [],
        "truncated": limited,
    }


class OfflineTests(unittest.TestCase):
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


class AnalyzePageTests(OfflineTests):
    def setUp(self):
        super().setUp()
        self.robots = Mock()
        self.robots.can_fetch.return_value = True
        self.robots.crawl_delay.return_value = None
        self.robots.request_rate.return_value = None

        self.enterContext(
            patch.object(page, "load_robots_policy", return_value=self.robots)
        )
        self.fetch = self.enterContext(patch.object(page, "fetch_document"))
        self.parse = self.enterContext(
            patch.object(page, "analyze_html", return_value=parsed_result())
        )

    def test_successful_html_report(self):
        self.fetch.return_value = (200, b"<script></script>", False, None)
        report = page.analyze_page(HOST)
        self.assertEqual(report["status"], "ok")
        self.assertEqual(report["summary"], {"script_tags": 1})
        self.assertEqual(report["http_status"], 200)
        self.parse.assert_called_once_with(b"<script></script>", HOME)
        self.fetch.assert_called_once_with(
            HOST, HOME, page.HTML_LIMIT, page.HTML_MEDIA_TYPES
        )

    def test_same_host_redirect_and_robots_recheck(self):
        self.fetch.side_effect = [
            (303, None, False, "/home"),
            (200, b"<html></html>", False, None),
        ]
        self.parse.return_value = {**parsed_result(), "page_url": HOME + "home"}
        result = page.analyze_page(HOST)
        self.assertEqual(result["status"], "ok")
        self.assertEqual(result["redirect_count"], 1)
        self.assertEqual(result["page_url"], HOME + "home")
        self.parse.assert_called_once_with(b"<html></html>", HOME + "home")
        self.assertEqual(
            [call.args[0] for call in self.robots.can_fetch.call_args_list],
            [HOME, HOME + "home"],
        )

    def test_redirect_outside_hostname_is_not_followed(self):
        self.fetch.return_value = (302, None, False, "https://example.net/")
        result = page.analyze_page(HOST)
        self.assertEqual(result["status"], "partial")
        self.assertIsNone(result["summary"])
        self.fetch.assert_called_once()
        self.parse.assert_not_called()

    def test_robots_disallowed_redirect_is_not_fetched(self):
        self.robots.can_fetch.side_effect = [True, False]
        self.fetch.return_value = (302, None, False, "/restricted")
        result = page.analyze_page(HOST)
        self.assertEqual(result["status"], "partial")
        self.assertIn("Robots policy disallows", result["error"])
        self.fetch.assert_called_once()

    def test_redirect_loop_and_limit(self):
        self.fetch.return_value = (302, None, False, "/")
        result = page.analyze_page(HOST)
        self.assertEqual(result["error"], "Page redirect loop detected")
        self.fetch.assert_called_once()

        self.fetch.reset_mock()
        self.fetch.side_effect = [
            (302, None, False, f"/hop-{i}") for i in range(page.MAX_REDIRECTS + 1)
        ]
        result = page.analyze_page(HOST)
        self.assertEqual(result["error"], "Page redirect limit reached")
        self.assertEqual(self.fetch.call_count, page.MAX_REDIRECTS + 1)

    def test_http_error_does_not_produce_empty_success_report(self):
        for code in (403, 404, 429, 503):
            with self.subTest(code=code):
                self.fetch.return_value = (code, None, False, None)
                result = page.analyze_page(HOST)
                self.assertEqual(result["status"], "partial")
                self.assertEqual(result["http_status"], code)
                self.assertIsNone(result["summary"])
                self.parse.assert_not_called()

    def test_blocked_destination_is_reported(self):
        self.fetch.side_effect = DestinationBlocked("Blocked", "127.0.0.1")
        result = page.analyze_page(HOST)
        self.assertEqual(result["status"], "partial")
        self.assertIsNone(result["summary"])
        self.assertEqual(
            result["error"], "Blocked non-public or unsupported destination"
        )

    def test_truncated_body_or_result_is_marked_partial(self):
        for body_limited, list_limited in ((True, False), (False, True)):
            with self.subTest(body_limited=body_limited, list_limited=list_limited):
                self.fetch.return_value = (200, b"<html></html>", body_limited, None)
                self.parse.return_value = parsed_result(list_limited)
                result = page.analyze_page(HOST)
                self.assertEqual(result["status"], "partial")
                self.assertTrue(result["truncated"])
                self.assertIsNotNone(result["summary"])
                self.assertTrue(result["note"])


class WorkerTests(OfflineTests):
    def setUp(self):
        super().setUp()
        self.slots = Mock()
        self.slots.acquire.return_value = True
        self.enterContext(patch.object(page, "WORKERS", self.slots))
        self.run = self.enterContext(patch.object(page.process_runner, "run_process"))

    def test_successful_result_and_timeout_configuration(self):
        data = {**page.new_report(HOST), **parsed_result(), "status": "ok"}
        self.run.return_value = SimpleNamespace(
            returncode=0,
            stdout=page.RESULT_PREFIX + page.process_runner.encode_worker_result(data),
        )
        self.assertEqual(page.run_worker(HOST), data)
        self.assertEqual(self.run.call_args.kwargs["timeout"], page.WORKER_TIMEOUT)
        self.slots.release.assert_called_once()

    def test_busy_worker_does_not_start_process(self):
        self.slots.acquire.return_value = False
        self.assertIn("busy", page.run_worker(HOST)["error"])
        self.run.assert_not_called()
        self.slots.release.assert_not_called()

    def test_timeout_releases_worker_slot(self):
        self.run.side_effect = subprocess.TimeoutExpired("synthetic", 20)
        result = page.run_worker(HOST)
        self.assertEqual(result["error"], "Client-side analysis timed out")
        self.slots.release.assert_called_once()

    def test_worker_rejects_result_for_another_hostname(self):
        self.run.return_value = SimpleNamespace(
            returncode=0,
            stdout=page.RESULT_PREFIX
            + page.process_runner.encode_worker_result(page.new_report("example.net")),
        )
        with self.assertLogs("uvicorn.error", level="ERROR"):
            result = page.run_worker(HOST)
        self.assertEqual(result["error"], "Client-side analysis worker failed")
        self.slots.release.assert_called_once()


class CacheAndRouteTests(OfflineTests):
    def setUp(self):
        super().setUp()
        self.enterContext(
            patch.object(
                page,
                "CACHE",
                TTLCache(
                    ttl=page.CACHE_TTL,
                    max_entries=10,
                    cacheable=lambda result: result.get("status") == "ok",
                ),
            )
        )
        self.worker = self.enterContext(patch.object(page, "run_worker"))

    def test_complete_results_are_cached(self):
        self.worker.return_value = {**page.new_report(HOST), "status": "ok"}
        first = page.get_page_analysis(HOST)
        second = page.get_page_analysis(HOST)
        self.assertFalse(first["cached"])
        self.assertEqual({**first, "cached": True}, second)
        self.worker.assert_called_once_with(HOST, path="/", scheme="https")

    def test_partial_results_are_not_cached(self):
        self.worker.return_value = page.new_report(HOST)
        page.get_page_analysis(HOST)
        page.get_page_analysis(HOST)
        self.assertEqual(self.worker.call_count, 2)

    def test_invalid_hostname_is_rejected_without_worker(self):
        self.assertEqual(
            page.get_page_analysis("https://example.com")["error"], "Invalid hostname"
        )
        self.worker.assert_not_called()

    def test_route_validates_and_normalizes_domain(self):
        with patch.object(client_side, "get_page_analysis") as lookup:
            lookup.return_value = {"status": "ok"}
            result = client_side.client_side_analysis("EXAMPLE.COM.")
            self.assertEqual(result["data"], {"status": "ok"})
            self.assertEqual(result["target"], "https://example.com/")
            lookup.assert_called_once_with(
                HOST, path="/", scheme="https", refresh=False
            )

    def test_route_rejects_invalid_domain(self):
        with patch.object(client_side, "get_page_analysis") as lookup:
            with self.assertRaises(HTTPException) as error:
                client_side.client_side_analysis("https://example.com")
            self.assertEqual(error.exception.status_code, 400)
            lookup.assert_not_called()


class TargetURLTests(OfflineTests):
    def test_initial_targets(self):
        for path, scheme in (
            ("/", "https"),
            ("/about", "http"),
            ("/some%20page", "https"),
        ):
            with self.subTest(path=path, scheme=scheme):
                self.assertEqual(
                    page.validate_page_target(HOST, path, scheme),
                    f"{scheme}://{HOST}{path}",
                )

    def test_rejects_invalid_paths_and_schemes(self):
        for path in (
            "",
            "about",
            "//example.net/",
            "/a?x=1",
            "/a#fragment",
            "/a\\b",
            "/a\n",
            "/a b",
            "/a%GG",
            "/a%2",
            "/" + "a" * 2048,
            "/ć",
        ):
            with self.subTest(path=path):
                with self.assertRaises(ValueError):
                    page.validate_page_target(HOST, path)

        with self.assertRaises(ValueError):
            page.validate_page_target(HOST, "/", "file")

    def test_route_forwards_path_scheme_and_refresh(self):
        with patch.object(client_side, "get_page_analysis") as lookup:
            lookup.return_value = {"status": "ok"}
            result = client_side.client_side_analysis(
                HOST, path="/about", scheme="http", refresh=True
            )
            self.assertEqual(result["data"], {"status": "ok"})
            self.assertEqual(result["target"], "http://example.com/about")
            lookup.assert_called_once_with(
                HOST, path="/about", scheme="http", refresh=True
            )

    def test_invalid_path_does_not_invoke_worker(self):
        with patch.object(client_side, "get_page_analysis") as lookup:
            with self.assertRaises(HTTPException) as error:
                client_side.client_side_analysis(HOST, path="//example.net/")
            self.assertEqual(error.exception.status_code, 400)
            lookup.assert_not_called()

    def test_analysis_uses_the_requested_path_and_protocol(self):
        with patch.object(page, "load_robots_policy", return_value=None):
            with patch.object(
                page,
                "fetch_document",
                return_value=(200, b"<html></html>", False, None),
            ) as fetch:
                with patch.object(page, "analyze_html", return_value=parsed_result()):
                    result = page.analyze_page(HOST, path="/about", scheme="http")
        self.assertEqual(result["target_url"], "http://example.com/about")
        self.assertEqual(result["final_protocol"], "HTTP")
        fetch.assert_called_once_with(
            HOST, "http://example.com/about", page.HTML_LIMIT, page.HTML_MEDIA_TYPES
        )

    def test_https_fallback_preserves_selected_path(self):
        with patch.object(page, "load_robots_policy", return_value=None):
            with patch.object(
                page,
                "fetch_document",
                side_effect=[
                    ConnectionRefusedError(),
                    (200, b"<html></html>", False, None),
                ],
            ) as fetch:
                with patch.object(page, "analyze_html", return_value=parsed_result()):
                    result = page.analyze_page(HOST, path="/about")
        self.assertEqual(result["target_url"], "https://example.com/about")
        self.assertTrue(result["http_fallback"])
        self.assertEqual(
            [c.args[1] for c in fetch.call_args_list],
            ["https://example.com/about", "http://example.com/about"],
        )

    def test_cache_keys_include_path_and_protocol_and_refresh(self):
        cache = TTLCache(
            ttl=60, max_entries=10, cacheable=lambda r: r["status"] == "ok"
        )
        with patch.object(page, "CACHE", cache):
            with patch.object(
                page, "run_worker", return_value={"status": "ok"}
            ) as worker:
                page.get_page_analysis(HOST, path="/about")
                page.get_page_analysis(HOST, path="/about")
                self.assertEqual(worker.call_count, 1)
                page.get_page_analysis(HOST, path="/contact")
                page.get_page_analysis(HOST, path="/about", scheme="http")
                self.assertEqual(worker.call_count, 3)
                page.get_page_analysis(HOST, path="/about", refresh=True)
                self.assertEqual(worker.call_count, 4)
                page.get_page_analysis(HOST, path="/about")
                self.assertEqual(worker.call_count, 4)

    def test_refresh_replaces_completed_cache_entry(self):
        cache = TTLCache(
            ttl=60, max_entries=10, cacheable=lambda r: r["status"] == "ok"
        )
        first = {"status": "ok", "version": 1}
        second = {"status": "ok", "version": 2}
        fetch = Mock(side_effect=[first, second])
        self.assertEqual(cache.get_or_fetch("key", fetch), {**first, "cached": False})
        self.assertEqual(
            cache.get_or_fetch("key", fetch, refresh=True), {**second, "cached": False}
        )
        self.assertEqual(cache.get_or_fetch("key", fetch), {**second, "cached": True})
        self.assertEqual(fetch.call_count, 2)


class TargetWorkerTests(OfflineTests):
    """Also verify worker arguments and target-bound result validation."""

    def setUp(self):
        super().setUp()
        self.slots = Mock()
        self.slots.acquire.return_value = True
        self.enterContext(patch.object(page, "WORKERS", self.slots))
        self.run = self.enterContext(patch.object(page.process_runner, "run_process"))

    def test_worker_passes_path_and_scheme(self):
        target = "http://example.com/about"
        data = {**page.new_report(HOST, target), **parsed_result(), "status": "ok"}
        self.run.return_value = SimpleNamespace(
            returncode=0,
            stdout=page.RESULT_PREFIX + page.process_runner.encode_worker_result(data),
        )
        self.assertEqual(page.run_worker(HOST, path="/about", scheme="http"), data)
        self.assertEqual(self.run.call_args.args[0][-3:], [HOST, "/about", "http"])

    def test_worker_rejects_result_for_wrong_target(self):
        data = {**page.new_report(HOST), **parsed_result(), "status": "ok"}
        self.run.return_value = SimpleNamespace(
            returncode=0,
            stdout=page.RESULT_PREFIX + page.process_runner.encode_worker_result(data),
        )
        with self.assertLogs("uvicorn.error", level="ERROR"):
            result = page.run_worker(HOST, path="/about")
        self.assertEqual(result["error"], "Client-side analysis worker failed")


if __name__ == "__main__":
    unittest.main()
