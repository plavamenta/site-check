"""Offline regression tests for SiteCheck's server-side header analysis."""

import unittest
from unittest.mock import patch

from services.common.ttl_cache import TTLCache
from services.server_side import security_headers
from services.server_side.header_analysis import (
    analyze_headers,
    summarize_headers,
)

EXPECTED_HEADERS = {
    "Content-Security-Policy",
    "Strict-Transport-Security",
    "X-Frame-Options",
    "X-Content-Type-Options",
    "Referrer-Policy",
    "Permissions-Policy",
}


def by_name(headers):
    """Use the same lowercase name -> list format as the HTTP client."""
    return {item["name"]: item for item in analyze_headers(headers)}


class HeaderAnalysisTests(unittest.TestCase):
    def assert_header_status(self, name, values, expected):
        headers = {name.lower(): values}
        self.assertEqual(by_name(headers)[name]["status"], expected)

    def test_missing_headers(self):
        report = analyze_headers({})
        self.assertEqual(len(report), len(EXPECTED_HEADERS))
        self.assertEqual({item["name"] for item in report}, EXPECTED_HEADERS)
        for item in report:
            with self.subTest(header=item["name"]):
                self.assertEqual(item["status"], "Missing")
                self.assertIsNone(item["value"])
                self.assertTrue(item["description"])

    def test_unrelated_headers_do_not_count(self):
        report = analyze_headers({"server": ["example"], "content-type": ["text/html"]})
        self.assertEqual(
            summarize_headers(report),
            {
                "present": 0,
                "missing": 6,
                "review": 0,
                "covered": 0,
            },
        )

    def test_csp_weak_or_incomplete_policy_requires_review(self):
        for policy in (
            "default-src 'self'",
            "default-src *",
            "script-src 'unsafe-inline' 'unsafe-eval' *",
        ):
            with self.subTest(policy=policy):
                self.assert_header_status(
                    "Content-Security-Policy", [policy], "Review required"
                )

    def csp_report(self, *policies):
        return by_name({"content-security-policy": list(policies)})[
            "Content-Security-Policy"
        ]

    def test_restrictive_csp_passes_selected_checks(self):
        for policy in (
            "default-src 'none'",
            "default-src 'self'; object-src 'none'",
            "default-src 'none'; script-src 'nonce-YWJjMTIz' 'strict-dynamic' https: 'unsafe-inline'; object-src 'none'",
            "default-src 'self'; SCRIPT-SRC 'SELF'; OBJECT-SRC 'NONE'",
        ):
            with self.subTest(policy=policy):
                report = self.csp_report(policy)
                self.assertEqual(report["status"], "Present")
                self.assertEqual(report["findings"], [])
                self.assertIn("not a complete", report["assessment"])

    def test_csp_reports_actual_check_reasons(self):
        report = self.csp_report(
            "default-src *; script-src * 'unsafe-inline' 'unsafe-eval'; object-src *"
        )
        self.assertEqual(report["status"], "Review required")
        codes = {item["code"] for item in report["findings"]}
        self.assertTrue(
            {
                "csp_unsafe_inline",
                "csp_unsafe_eval",
                "csp_broad_scripts",
                "csp_broad_default",
                "csp_object_src",
            }.issubset(codes)
        )
        self.assertTrue(all(item["recommendation"] for item in report["findings"]))

    def test_csp_fallback_and_overrides(self):
        report = self.csp_report(
            "default-src 'none'; script-src 'self'; script-src-elem *; script-src-attr 'unsafe-inline'"
        )
        codes = {item["code"] for item in report["findings"]}
        self.assertIn("csp_broad_scripts", codes)
        self.assertIn("csp_unsafe_inline", codes)
        self.assertNotIn("csp_object_src", codes)
        report = self.csp_report(
            "default-src 'none'; script-src-elem 'self'; script-src 'unsafe-eval'"
        )
        self.assertIn("csp_unsafe_eval", {i["code"] for i in report["findings"]})

    def test_csp_multiple_enforced_policies_intersect(self):
        broad = (
            "default-src *; script-src * 'unsafe-inline' 'unsafe-eval'; object-src *"
        )
        strict = "default-src 'none'; object-src 'none'"
        for policies in ((broad, strict), (broad + ", " + strict,)):
            with self.subTest(policies=policies):
                self.assertEqual(self.csp_report(*policies)["status"], "Present")

    def test_csp_duplicate_directives_first_wins(self):
        report = self.csp_report("default-src 'none'; script-src *; script-src 'none'")
        self.assertIn("csp_broad_scripts", {i["code"] for i in report["findings"]})
        report = self.csp_report(
            "default-src 'none'; script-src 'none'; script-src *; frame-ancestors *; frame-ancestors 'none'"
        )
        self.assertNotIn("csp_broad_scripts", {i["code"] for i in report["findings"]})
        self.assertIn(
            "csp_duplicate_directive", {i["code"] for i in report["findings"]}
        )
        headers = by_name({"content-security-policy": [report["value"]]})
        self.assertEqual(headers["X-Frame-Options"]["status"], "Missing")

    def test_csp_missing_fallback_and_empty_source_list(self):
        report = self.csp_report("script-src 'self'; object-src 'none'")
        self.assertIn("csp_missing_default", {i["code"] for i in report["findings"]})
        self.assertEqual(
            self.csp_report("default-src; object-src")["status"], "Present"
        )

    def test_csp_style_inline_not_script_inline(self):
        report = self.csp_report(
            "default-src 'none'; style-src 'unsafe-inline'; object-src 'none'"
        )
        self.assertEqual(
            {i["code"] for i in report["findings"]}, {"csp_unsafe_inline_style"}
        )
        self.assertEqual(report["findings"][0]["severity"], "info")

    def test_csp_nonce_hash_and_exact_tokens(self):
        report = self.csp_report(
            "default-src 'none'; script-src 'nonce-dGVzdA==' 'unsafe-inline'; object-src 'none'"
        )
        self.assertEqual(report["status"], "Present")
        report = self.csp_report(
            "default-src 'none'; script-src 'nonce-' 'unsafe-inline'; object-src 'none'"
        )
        self.assertIn("csp_unsafe_inline", {i["code"] for i in report["findings"]})
        report = self.csp_report(
            "default-src 'none'; script-src https://example.com/unsafe-eval.js; object-src 'none'"
        )
        self.assertEqual(report["status"], "Present")

    def test_report_only_csp_does_not_provide_enforced_protection(self):
        report = by_name(
            {"content-security-policy-report-only": ["frame-ancestors 'none'"]}
        )
        self.assertEqual(report["Content-Security-Policy"]["status"], "Missing")
        self.assertEqual(
            report["Content-Security-Policy"]["findings"][0]["code"], "csp_report_only"
        )
        self.assertEqual(report["X-Frame-Options"]["status"], "Missing")

    def test_restrictive_frame_ancestors_covers_missing_xfo(self):
        for policy in (
            "frame-ancestors 'none'",
            "default-src 'self'; frame-ancestors 'self';",
            "FRAME-ANCESTORS 'NONE'",
        ):
            with self.subTest(policy=policy):
                report = by_name({"content-security-policy": [policy]})
                self.assertEqual(report["X-Frame-Options"]["status"], "Covered by CSP")

    def test_other_csp_directives_do_not_cover_xfo(self):
        # SiteCheck recognizes only its supported frame-ancestors forms.
        for policy in (
            "default-src 'none'",
            "frame-src 'none'",
            "frame-ancestors *",
            "frame-ancestors 'self' https://example.com",
        ):
            with self.subTest(policy=policy):
                report = by_name({"content-security-policy": [policy]})
                self.assertEqual(report["X-Frame-Options"]["status"], "Missing")

    def test_x_frame_options(self):
        for values, expected in (
            (["DENY"], "Present"),
            ([" sameorigin "], "Present"),
            (["ALLOWALL"], "Review required"),
            (["ALLOW-FROM https://example.com"], "Review required"),
            (["DENY", "SAMEORIGIN"], "Review required"),
            ([""], "Missing"),
        ):
            with self.subTest(values=values):
                self.assert_header_status("X-Frame-Options", values, expected)

    def test_positive_hsts_max_age(self):
        for value in (
            "max-age=31536000",
            "max-age=63072000; includeSubDomains",
            'MAX-AGE = "31536000"',
        ):
            with self.subTest(value=value):
                self.assert_header_status(
                    "Strict-Transport-Security", [value], "Present"
                )

    def test_short_positive_hsts_is_valid_but_requires_review(self):
        for value in ("max-age=1", "MAX-AGE = 3600", 'max-age="31535999"'):
            with self.subTest(value=value):
                report = by_name({"strict-transport-security": [value]})[
                    "Strict-Transport-Security"
                ]
                self.assertEqual(report["status"], "Review required")
                self.assertEqual(report["findings"][0]["code"], "hsts_short_max_age")

    def test_hsts_http_does_not_establish_enforcement(self):
        report = next(
            item
            for item in analyze_headers(
                {
                    "strict-transport-security": ['max-age="31536000"'],
                },
                https=False,
            )
            if item["name"] == "Strict-Transport-Security"
        )
        self.assertEqual(report["status"], "Review required")
        self.assertEqual(report["findings"][0]["code"], "hsts_insecure_response")

    def test_invalid_or_disabled_hsts_requires_review(self):
        for values in (
            ["max-age=0"],
            ["max-age=-1"],
            ["max-age=abc"],
            ["includeSubDomains"],
            ["other-max-age=31536000"],
            ["max-age=31536000", "max-age=0"],
            ["max-age=0; max-age=31536000"],
            ['max-age="31536000'],
        ):
            with self.subTest(values=values):
                self.assert_header_status(
                    "Strict-Transport-Security", values, "Review required"
                )

    def test_content_type_options(self):
        for values, expected in (
            (["nosniff"], "Present"),
            ([" NOSNIFF "], "Present"),
            (["sniff"], "Review required"),
            (["nosniff", "invalid"], "Review required"),
        ):
            with self.subTest(values=values):
                self.assert_header_status("X-Content-Type-Options", values, expected)

    def test_referrer_policy(self):
        for values, expected in (
            (["no-referrer"], "Present"),
            (["same-origin"], "Present"),
            (["strict-origin"], "Present"),
            ([" STRICT-ORIGIN-WHEN-CROSS-ORIGIN "], "Present"),
            (["no-referrer, strict-origin-when-cross-origin"], "Present"),
            (["no-referrer", "strict-origin-when-cross-origin"], "Present"),
            (["unknown-token, no-referrer, another-unknown"], "Present"),
            (["no-referrer,unsafe-url"], "Review required"),
            (["unsafe-url"], "Review required"),
            (["invalid-policy"], "Review required"),
        ):
            with self.subTest(values=values):
                self.assert_header_status("Referrer-Policy", values, expected)

    def test_referrer_uses_last_recognized_policy(self):
        report = by_name(
            {
                "referrer-policy": [
                    "no-referrer, strict-origin-when-cross-origin, future-policy"
                ]
            }
        )["Referrer-Policy"]
        self.assertEqual(report["status"], "Present")
        self.assertIn(
            "Effective policy: strict-origin-when-cross-origin", report["assessment"]
        )
        self.assertIn("Unrecognized tokens are ignored", report["assessment"])

    def test_permissions_policy_requires_manual_review(self):
        self.assert_header_status(
            "Permissions-Policy", ["camera=(), microphone=()"], "Review required"
        )

    def test_summary_counts_every_status(self):
        report = analyze_headers(
            {
                "content-security-policy": [
                    "default-src 'self'; frame-ancestors 'none'"
                ],
                "strict-transport-security": ["max-age=31536000"],
                "x-content-type-options": ["nosniff"],
                "referrer-policy": ["unsafe-url"],
            }
        )
        summary = summarize_headers(report)
        self.assertEqual(
            summary,
            {
                "present": 2,
                "missing": 1,
                "review": 2,
                "covered": 1,
            },
        )
        self.assertEqual(sum(summary.values()), len(report))


class ResponseAccessTests(unittest.TestCase):
    def setUp(self):
        # The complete response is synthetic. No live HTTP or DNS lookup.
        self.redirect_mock = self.enterContext(
            patch.object(security_headers, "get_https_redirects")
        )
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

    def mock_response(self, status=200, headers=None, completed=True, downgrade=False):
        response = {
            "url": "https://example.com/",
            "http_status": status,
            "connected_ip": "8.8.8.8",
            "headers": headers or {},
        }
        redirects = {
            "http": {},
            "https": {"completed": completed, "downgrade": downgrade},
        }
        self.redirect_mock.return_value = (redirects, response)

    def assert_partial_without_analysis(self, result, access_status):
        self.assertEqual(result["status"], "partial")
        self.assertEqual(result["access_status"], access_status)
        for name in ("security_headers", "summary", "cookie_security"):
            self.assertIsNone(result[name])
        self.assertTrue(result["analysis_warning"])

    def test_unavailable_response_is_not_reported_as_missing_headers(self):
        self.mock_response()
        redirects, _ = self.redirect_mock.return_value
        self.redirect_mock.return_value = (redirects, None)
        result = security_headers._fetch_security_headers("example.com")
        self.assert_partial_without_analysis(result, "Unavailable")
        self.assertIsNone(result["http_status"])

    def test_restricted_responses_do_not_analyze_challenge_or_error_pages(self):
        for status, label in (
            (401, "Authentication required"),
            (403, "Access forbidden"),
            (404, "Page not found"),
            (407, "Proxy authentication required"),
            (429, "Rate limited"),
            (451, "Access restricted"),
            (500, "HTTP error response"),
            (503, "Service unavailable"),
        ):
            with self.subTest(status=status):
                self.mock_response(status, {"server": ["cloudflare"]})
                result = security_headers._fetch_security_headers("example.com")
                self.assert_partial_without_analysis(result, label)
                self.assertEqual(result["http_status"], status)

    def test_explicit_challenge_header_prevents_normal_page_analysis(self):
        for status in (200, 403):
            with self.subTest(status=status):
                self.mock_response(status, {"cf-mitigated": [" CHALLENGE "]})
                result = security_headers._fetch_security_headers("example.com")
                self.assert_partial_without_analysis(result, "Challenge detected")

    def test_normal_cloudflare_response_is_analyzed(self):
        self.mock_response(
            headers={
                "server": ["cloudflare"],
                "strict-transport-security": ["max-age=31536000"],
            }
        )
        result = security_headers._fetch_security_headers("example.com")
        self.assertEqual(result["status"], "ok")
        self.assertEqual(result["access_status"], "Response received")
        self.assertEqual(
            result["summary"],
            {
                "present": 1,
                "missing": 5,
                "review": 0,
                "covered": 0,
            },
        )
        self.assertIsNone(result["analysis_warning"])

    def test_incomplete_or_downgraded_chain_is_marked_partial(self):
        for completed, downgrade in ((False, False), (True, True)):
            with self.subTest(completed=completed, downgrade=downgrade):
                self.mock_response(
                    completed=completed,
                    downgrade=downgrade,
                )
                result = security_headers._fetch_security_headers("example.com")
                self.assertEqual(result["status"], "partial")
                self.assertEqual(result["access_status"], "Last reachable response")
                self.assertIsNotNone(result["summary"])
                self.assertTrue(result["analysis_warning"])

    def test_partial_results_are_not_cached(self):
        self.mock_response(429)
        cache = TTLCache(
            ttl=1200, max_entries=10, cacheable=lambda r: r["status"] == "ok"
        )
        with patch.object(security_headers, "CACHE", cache):
            result = security_headers.get_security_headers("example.com")
            self.assert_partial_without_analysis(result, "Rate limited")
            self.assertFalse(result["cached"])
            self.assertFalse(
                security_headers.get_security_headers("example.com")["cached"]
            )

    def test_successful_results_can_be_cached(self):
        self.mock_response()
        cache = TTLCache(
            ttl=1200, max_entries=10, cacheable=lambda r: r["status"] == "ok"
        )
        with patch.object(security_headers, "CACHE", cache):
            result = security_headers.get_security_headers("example.com")
            self.assertEqual(result["status"], "ok")
            self.assertFalse(result["cached"])
            second = security_headers.get_security_headers("example.com")
            self.assertEqual(second, {**result, "cached": True})


if __name__ == "__main__":
    unittest.main()
