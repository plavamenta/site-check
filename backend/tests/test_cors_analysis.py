"""Offline regression tests for CORS observation and bounded HTTP requests."""

import json
import ssl
import unittest
from unittest.mock import call, patch

from services.common import document_connection, http_client
from services.common.network import DestinationBlocked
from services.common.ttl_cache import TTLCache
from services.server_side import cors_analysis as cors

A, B = cors.TEST_ORIGINS
TARGET = "https://example.com/"


def response(origin=None, credentials=None, vary=None, status=200, location=None):
    headers = {}
    if origin is not None:
        headers["access-control-allow-origin"] = (
            origin if isinstance(origin, list) else [origin]
        )
    if credentials is not None:
        headers["access-control-allow-credentials"] = (
            credentials if isinstance(credentials, list) else [credentials]
        )
    if vary is not None:
        headers["vary"] = [vary]
    if location is not None:
        headers["location"] = location if isinstance(location, list) else [location]
    return {"http_status": status, "headers": headers}


class CORSTests(unittest.TestCase):
    def setUp(self):
        self.enterContext(
            patch(
                "socket.create_connection",
                side_effect=AssertionError("Unexpected connection"),
            )
        )

    def report(self, first, second):
        with patch.object(cors, "fetch_cors_response", side_effect=[first, second]):
            return cors._run_cors_analysis(TARGET)

    def test_both_origins_reflected_with_credentials(self):
        report = self.report(
            response(A, "true", "Origin"), response(B, "true", "Origin")
        )
        self.assertEqual(report["status"], "ok")
        self.assertEqual(
            [p["origin_policy"] for p in report["probes"]], ["reflected", "reflected"]
        )
        self.assertEqual(
            [f["code"] for f in report["findings"]], ["credentialed_reflection"]
        )

    def test_wildcard_with_credentials_is_not_reflection(self):
        report = self.report(response("*", "true"), response("*", "true"))
        self.assertEqual(
            {f["code"] for f in report["findings"]},
            {"wildcard", "wildcard_credentials"},
        )

    def test_public_wildcard_is_informational(self):
        report = self.report(response("*"), response("*"))
        self.assertEqual([f["severity"] for f in report["findings"]], ["info"])

    def test_exact_origin_comparison(self):
        for value in ("https://sitecheck-a.invalid.example.com", A + "/", "null"):
            with self.subTest(value=value):
                self.assertNotEqual(
                    cors.analyze_probe(A, response(value))["origin_policy"], "reflected"
                )

    def test_multiple_allow_origin_values_are_invalid(self):
        for value in ([A, B], [A, A], A + ", " + B, ""):
            with self.subTest(value=value):
                self.assertEqual(
                    cors.analyze_probe(A, response(value))["origin_policy"], "invalid"
                )

    def test_credentials_header_case_and_duplicates(self):
        for value in ("True", "false", ["true", "true"], "true, true", None):
            with self.subTest(value=value):
                self.assertFalse(
                    cors.analyze_probe(A, response(A, value))["credentials_advertised"]
                )
        self.assertTrue(
            cors.analyze_probe(A, response(A, "true"))["credentials_advertised"]
        )

    def test_missing_vary_detected_only_when_values_differ(self):
        report = self.report(response(A), response(B))
        self.assertIn("vary_origin_missing", {f["code"] for f in report["findings"]})
        report = self.report(
            response(A, vary="Accept-Encoding, Origin"), response(B, vary="*")
        )
        self.assertNotIn("vary_origin_missing", {f["code"] for f in report["findings"]})
        report = self.report(response("*"), response("*"))
        self.assertNotIn("vary_origin_missing", {f["code"] for f in report["findings"]})

    def test_no_cors_allowance_observed(self):
        report = self.report(response(), response())
        self.assertEqual(report["status"], "ok")
        self.assertEqual(report["findings"], [])
        self.assertTrue(
            all(p["origin_policy"] == "not_observed" for p in report["probes"])
        )

    def test_redirect_error_and_rate_limit_stop_probes(self):
        for status in (301, 403, 429, 503):
            with (
                self.subTest(status=status),
                patch.object(
                    cors,
                    "fetch_cors_response",
                    return_value=response(A, "true", status=status),
                ) as fetch,
            ):
                report = cors._run_cors_analysis(TARGET)
                self.assertEqual(report["status"], "partial")
                self.assertEqual(report["findings"], [])
                fetch.assert_called_once_with(TARGET, A)

    def test_challenge_stops_probes(self):
        data = response(A, "true")
        data["headers"]["cf-mitigated"] = ["challenge"]
        with patch.object(cors, "fetch_cors_response", return_value=data) as fetch:
            report = cors._run_cors_analysis(TARGET)
        self.assertEqual(report["status"], "partial")
        self.assertEqual(report["findings"], [])
        fetch.assert_called_once()

    def test_partial_result_preserves_first_observation(self):
        report = self.report(response(A, "true", "Origin"), response(status=403))
        self.assertEqual(report["status"], "partial")
        self.assertEqual(
            [f["code"] for f in report["findings"]], ["single_credentialed_reflection"]
        )

    def test_blocked_or_tls_failure_is_incomplete(self):
        for error in (
            DestinationBlocked("Blocked"),
            ssl.SSLCertVerificationError("Bad cert"),
        ):
            with (
                self.subTest(error=error),
                patch.object(cors, "fetch_cors_response", side_effect=error) as fetch,
            ):
                report = cors._run_cors_analysis(TARGET)
                self.assertEqual(report["status"], "partial")
                fetch.assert_called_once()

    def test_target_validation(self):
        self.assertEqual(
            cors.build_target("example.com", "/api", "https"), "https://example.com/api"
        )
        for path in (
            "//other.example/x",
            "/a?token=x",
            "/a#b",
            "/a\\b",
            "/bad%ZZ",
            "/a\n",
        ):
            with self.subTest(path=path), self.assertRaises(ValueError):
                cors.build_target("example.com", path, "https")
        with self.assertRaises(ValueError):
            cors.build_target("example.com", "/", "file")

    def test_request_uses_pinned_connections_no_credentials_or_body(self):
        for scheme, port, cls in (
            ("https", 443, http_client.PublicHTTPSConnection),
            ("http", 80, http_client.PublicHTTPConnection),
        ):
            with (
                self.subTest(scheme=scheme),
                patch.object(
                    http_client, "resolve_public_addresses", return_value=["8.8.8.8"]
                ) as resolve,
                patch.object(document_connection, "connect_document") as connect,
            ):
                conn = connect.return_value
                resp = conn.getresponse.return_value
                resp.status = 200
                resp.getheaders.return_value = [
                    ("Access-Control-Allow-Origin", A),
                    ("Set-Cookie", "secret=value"),
                ]
                result = cors.fetch_cors_response(f"{scheme}://example.com/test", A)
                resolve.assert_called_once_with("example.com", port)
                connect.assert_called_once_with(cls, "example.com", ["8.8.8.8"], port)
                self.assertEqual(conn.request.call_args.args, ("GET", "/test"))
                headers = conn.request.call_args.kwargs["headers"]
                self.assertEqual(headers["Origin"], A)
                self.assertNotIn("Cookie", headers)
                self.assertNotIn("Authorization", headers)
                self.assertNotIn("set-cookie", result["headers"])
                resp.read.assert_not_called()
                conn.close.assert_called_once()

    def test_origin_allowlist_and_blocked_dns(self):
        with patch.object(http_client, "resolve_public_addresses") as resolve:
            with self.assertRaises(ValueError):
                cors.fetch_cors_response(TARGET, "https://other.example")
            resolve.assert_not_called()
        with (
            patch.object(
                http_client,
                "resolve_public_addresses",
                side_effect=DestinationBlocked("Private"),
            ),
            patch.object(document_connection, "connect_document") as connect,
        ):
            with self.assertRaises(DestinationBlocked):
                cors.fetch_cors_response(TARGET, A)
            connect.assert_not_called()

    def test_all_redirect_codes_and_final_headers(self):
        for code in (301, 302, 303, 307, 308):
            with (
                self.subTest(code=code),
                patch.object(
                    cors,
                    "fetch_cors_response",
                    side_effect=[
                        response("*", status=code, location="/final"),
                        response(A, "true", "Origin"),
                        response(status=code, location="/final"),
                        response(B, "true", "Origin"),
                    ],
                ) as fetch,
            ):
                report = cors._run_cors_analysis(TARGET)
                self.assertEqual(report["status"], "ok")
                self.assertTrue(report["same_final_url"])
                self.assertEqual(
                    [f["code"] for f in report["findings"]], ["credentialed_reflection"]
                )
                self.assertEqual(
                    fetch.call_args_list,
                    [
                        call(TARGET, A),
                        call(TARGET + "final", A),
                        call(TARGET, B),
                        call(TARGET + "final", B),
                    ],
                )
                self.assertEqual(report["probes"][0]["final_url"], TARGET + "final")
                self.assertEqual(report["probes"][0]["redirect_count"], 1)

    def test_https_to_http_allowed_and_reported(self):
        http_url = "http://example.com/page"
        with patch.object(
            cors,
            "fetch_cors_response",
            side_effect=[
                response(status=303, location=http_url),
                response(),
                response(status=303, location=http_url),
                response(),
            ],
        ) as fetch:
            report = cors._run_cors_analysis(TARGET)
        self.assertEqual(report["status"], "ok")
        self.assertTrue(report["probes"][0]["https_downgrade"])
        self.assertEqual(report["probes"][0]["final_url"], http_url)
        self.assertEqual(fetch.call_args_list[1], call(http_url, A))
        self.assertIn("https_downgrade", {f["code"] for f in report["findings"]})

    def test_redirect_limit_is_ten_and_eleventh_redirect_is_not_followed(self):
        self.assertEqual(cors.MAX_REDIRECTS, 10)
        redirects = [response(status=302, location=f"/{i}") for i in range(1, 12)]
        with patch.object(cors, "fetch_cors_response", side_effect=redirects) as fetch:
            report = cors._run_cors_analysis(TARGET)
        probe = report["probes"][0]
        self.assertEqual(report["status"], "partial")
        self.assertEqual(probe["redirect_count"], 10)
        self.assertEqual(len(probe["redirect_chain"]), 11)
        self.assertIsNone(probe["final_url"])
        self.assertIn("limit", probe["error"].lower())
        self.assertEqual(fetch.call_count, 11)

    def test_ten_redirects_can_reach_success(self):
        redirects = [response(status=302, location=f"/{i}") for i in range(1, 11)]
        with patch.object(
            cors, "fetch_cors_response", side_effect=redirects + [response()]
        ) as fetch:
            probe, final_url = cors.trace_probe(TARGET, A)
        self.assertEqual(probe["status"], "ok")
        self.assertEqual(probe["redirect_count"], 10)
        self.assertEqual(final_url, TARGET + "10")
        self.assertEqual(fetch.call_count, 11)

    def test_loop_stops_without_repeating_request(self):
        with patch.object(
            cors,
            "fetch_cors_response",
            side_effect=[
                response(status=302, location="/next"),
                response(status=302, location="/"),
            ],
        ) as fetch:
            report = cors._run_cors_analysis(TARGET)
        self.assertEqual(report["status"], "partial")
        self.assertIn("loop", report["probes"][0]["error"].lower())
        self.assertEqual(fetch.call_count, 2)

    def test_redirect_scope_and_query_policy(self):
        for location in (
            "https://other.example.com/",
            "https://www.example.com/",
            "https://127.0.0.1/",
            "https://example.com:8443/",
            "https://user:password@example.com/",
            "file:///etc/passwd",
            "/next" + chr(10),
            "/next" + chr(92),
            ["/one", "/two"],
        ):
            with (
                self.subTest(location=location),
                patch.object(
                    cors,
                    "fetch_cors_response",
                    return_value=response(status=302, location=location),
                ) as fetch,
            ):
                report = cors._run_cors_analysis(TARGET)
                self.assertEqual(report["status"], "partial")
                self.assertIsNone(report["probes"][0]["final_url"])
                fetch.assert_called_once_with(TARGET, A)

    def test_different_final_resources_are_not_compared(self):
        with patch.object(
            cors,
            "fetch_cors_response",
            side_effect=[
                response(status=302, location="/final?lang=en"),
                response(A, "true"),
                response(status=302, location="/final?lang=de"),
                response(B, "true"),
            ],
        ):
            report = cors._run_cors_analysis(TARGET)
        self.assertFalse(report["same_final_url"])
        findings = {f["code"] for f in report["findings"]}
        self.assertIn("different_final_urls", findings)
        self.assertNotIn("credentialed_reflection", findings)
        self.assertNotIn("vary_origin_missing", findings)
        serialized = json.dumps(report)
        self.assertIn("REDACTED", serialized)
        self.assertNotIn("lang=en", serialized)
        self.assertNotIn("lang=de", serialized)

    def test_validated_redirect_query_is_sent_but_not_reported(self):
        with (
            patch.object(
                http_client, "resolve_public_addresses", return_value=["8.8.8.8"]
            ),
            patch.object(document_connection, "connect_document") as connect,
        ):
            conn = connect.return_value
            resp = conn.getresponse.return_value
            resp.status = 200
            resp.getheaders.return_value = []
            cors.fetch_cors_response(TARGET + "page?lang=en", A)
            self.assertEqual(conn.request.call_args.args, ("GET", "/page?lang=en"))

    def test_every_redirect_reresolves_destination(self):
        with (
            patch.object(
                http_client,
                "resolve_public_addresses",
                side_effect=[["8.8.8.8"], DestinationBlocked("Private")],
            ) as resolve,
            patch.object(document_connection, "connect_document") as connect,
        ):
            conn = connect.return_value
            resp = conn.getresponse.return_value
            resp.status = 302
            resp.getheaders.return_value = [("Location", "/next")]
            report = cors._run_cors_analysis(TARGET)
            self.assertEqual(report["status"], "partial")
            self.assertIn("blocked", report["probes"][0]["error"].lower())
            self.assertEqual(
                resolve.call_args_list,
                [call("example.com", 443), call("example.com", 443)],
            )
            connect.assert_called_once()
            conn.close.assert_called_once()

    def test_challenge_on_redirect_is_not_followed(self):
        data = response(status=302, location="/next")
        data["headers"]["cf-mitigated"] = ["challenge"]
        with patch.object(cors, "fetch_cors_response", return_value=data) as fetch:
            report = cors._run_cors_analysis(TARGET)
        self.assertEqual(report["status"], "partial")
        self.assertIn("challenge", report["probes"][0]["error"].lower())
        fetch.assert_called_once()

    def test_cache_and_refresh(self):
        result = {"status": "ok", "probes": [], "findings": []}
        cache = TTLCache(
            ttl=1200, max_entries=10, cacheable=lambda r: r["status"] == "ok"
        )
        with (
            patch.object(cors, "CACHE", cache),
            patch.object(cors, "_run_cors_analysis", return_value=result) as run,
        ):
            self.assertFalse(cors.get_cors_analysis("example.com")["cached"])
            self.assertTrue(cors.get_cors_analysis("example.com")["cached"])
            run.assert_called_once_with(TARGET)
            self.assertFalse(
                cors.get_cors_analysis("example.com", refresh=True)["cached"]
            )
            self.assertEqual(run.call_count, 2)
            self.assertTrue(cors.get_cors_analysis("example.com")["cached"])
            self.assertEqual(run.call_count, 2)

    def test_incomplete_result_is_not_cached(self):
        cache = TTLCache(
            ttl=1200, max_entries=10, cacheable=lambda r: r["status"] == "ok"
        )
        with (
            patch.object(cors, "CACHE", cache),
            patch.object(
                cors, "_run_cors_analysis", return_value={"status": "partial"}
            ) as run,
        ):
            self.assertFalse(cors.get_cors_analysis("example.com")["cached"])
            self.assertFalse(cors.get_cors_analysis("example.com")["cached"])
            self.assertEqual(run.call_count, 2)


if __name__ == "__main__":
    unittest.main()
