"""Offline regression tests for CSP, cache and cross-origin observations."""

import unittest

from services.server_side.header_analysis import analyze_headers
from services.server_side.response_policies import (
    analyze_cache,
    analyze_response_policies,
)


class ResponsePolicyTests(unittest.TestCase):
    def test_csp_separate_modes_and_fallbacks(self):
        rows = {
            h["name"]: h
            for h in analyze_headers(
                {
                    "content-security-policy": [
                        "default-src 'none'; script-src 'nonce-AbCd12' https://example.com/Case; object-src 'none'"
                    ],
                    "content-security-policy-report-only": [
                        "frame-ancestors 'none'; base-uri 'self'"
                    ],
                }
            )
        }
        enforce, reporting = rows["Content-Security-Policy"]["policies"]
        entries = {r["directive"]: r for r in enforce["policies"][0]["directives"]}
        self.assertEqual(entries["connect-src"]["effective_directive"], "default-src")
        self.assertEqual(entries["base-uri"]["state"], "not_restricted")
        self.assertEqual(entries["form-action"]["state"], "not_restricted")
        self.assertEqual(
            entries["script-src"]["sources"],
            ["'[nonce/hash redacted]'", "https://example.com/Case"],
        )
        self.assertEqual(reporting["mode"], "report_only")
        self.assertEqual(rows["X-Frame-Options"]["status"], "Missing")

    def test_framing_conflict_and_covered(self):
        for policy, xfo, expected in (
            ("frame-ancestors *", "DENY", "Review required"),
            ("frame-ancestors 'self'", "DENY", "Review required"),
            ("frame-ancestors 'none'", "SAMEORIGIN", "Present"),
            ("frame-ancestors 'none'", None, "Covered by CSP"),
        ):
            with self.subTest(policy=policy, xfo=xfo):
                h = {"content-security-policy": [policy]}
                if xfo:
                    h["x-frame-options"] = [xfo]
                rows = {r["name"]: r for r in analyze_headers(h)}
                self.assertEqual(rows["X-Frame-Options"]["status"], expected)

    def test_cache_qualified_values_and_freshness(self):
        report = analyze_cache(
            {"cache-control": ['private="Set-Cookie, X-User", NO-CACHE, max-age="0"']}
        )
        self.assertEqual(report["status"], "observed")
        self.assertEqual(report["directives"][-1], {"name": "max-age", "value": 0})
        self.assertIn("not no-store", " ".join(report["notes"]))

    def test_cache_conflicts_and_cookie_privacy(self):
        report = analyze_cache(
            {
                "cache-control": ["public, s-maxage=600, max-age=100", "max-age=300"],
                "set-cookie": ["session=SECRET"],
            }
        )
        self.assertEqual(report["status"], "review")
        self.assertTrue(report["set_cookie_observed"])
        self.assertNotIn("SECRET", str(report))
        self.assertTrue(any("Repeated max-age" in v for v in report["issues"]))

    def test_cache_no_store_and_invalid_numeric(self):
        for value in (
            "no-store, public",
            "max-age=-1",
            "max-age=forever",
            'private="broken',
        ):
            with self.subTest(value=value):
                self.assertEqual(
                    analyze_cache({"cache-control": [value]})["status"], "review"
                )
        self.assertEqual(analyze_cache({})["status"], "not_observed")

    def test_isolation_only_enforced_https(self):
        headers = {
            "cross-origin-opener-policy": ["same-origin"],
            "cross-origin-embedder-policy-report-only": [
                'require-corp; report-to="endpoint"'
            ],
        }
        report = analyze_response_policies(headers, https=True)
        self.assertFalse(report["isolation_candidate"])
        self.assertEqual(report["cross_origin"][-1]["mode"], "report_only")
        headers["cross-origin-embedder-policy"] = ["credentialless"]
        self.assertTrue(
            analyze_response_policies(headers, https=True)["isolation_candidate"]
        )
        self.assertFalse(
            analyze_response_policies(headers, https=False)["isolation_candidate"]
        )
        headers["cross-origin-embedder-policy"].append("require-corp")
        self.assertFalse(
            analyze_response_policies(headers, https=True)["isolation_candidate"]
        )
