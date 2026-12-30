"""Offline regression tests for cookie parsing and attribute findings."""

import json
import unittest

from services.server_side.cookie_parser import parse_cookie
from services.server_side.cookie_security import analyze_cookie, get_cookie_security


class CookieSecurityTests(unittest.TestCase):
    def parse(self, header, path="/"):
        return parse_cookie(header, "example.com", path)

    def analyze(self, header, path="/"):
        return analyze_cookie(self.parse(header, path))

    def messages(self, header):
        return {item["message"] for item in self.analyze(header)["findings"]}

    def test_secure_host_only_session_cookie(self):
        result = self.analyze(
            "sessionid=example; sEcUrE; HTTPOnly; SameSite=Lax; Path=/"
        )
        self.assertEqual(result["status"], "Protected attributes")
        self.assertTrue(result["secure"])
        self.assertTrue(result["http_only"])
        self.assertTrue(result["host_only"])
        self.assertEqual(result["domain"], "example.com")
        self.assertEqual(result["same_site"], "Lax")
        self.assertEqual(result["type"], "Session")
        self.assertEqual(result["findings"], [])

    def test_missing_attributes_are_reported(self):
        messages = self.messages("sessionid=example")
        self.assertIn("Secure flag is missing", messages)
        self.assertIn("Cookie is accessible to JavaScript", messages)
        self.assertIn("SameSite policy is not explicitly set", messages)

    def test_samesite_none_requires_secure(self):
        self.assertIn(
            "SameSite=None requires Secure", self.messages("id=value; SameSite=None")
        )
        result = self.analyze("id=value; SameSite=None; Secure; HttpOnly")
        self.assertEqual(result["same_site"], "None")
        self.assertNotIn(
            "SameSite=None requires Secure",
            {item["message"] for item in result["findings"]},
        )

    def test_invalid_samesite(self):
        self.assertEqual(
            self.parse("id=value; SameSite=unknown")["same_site"], "Invalid"
        )
        self.assertIn(
            "Invalid SameSite attribute", self.messages("id=value; SameSite=unknown")
        )

    def test_domain_and_default_path(self):
        cookie = self.parse("id=value; Domain=.example.com", "/app/login")
        self.assertFalse(cookie["host_only"])
        self.assertEqual(cookie["domain"], ".example.com")
        self.assertEqual(cookie["path"], "/app")
        self.assertIn(
            "Cookie declares a Domain attribute",
            self.messages("id=value; Domain=.example.com"),
        )

    def test_cookie_prefixes(self):
        good = self.analyze(
            "__Host-id=value; Secure; HttpOnly; SameSite=Strict; Path=/"
        )
        self.assertEqual(good["status"], "Protected attributes")
        for header in (
            "__Host-id=value; HttpOnly; SameSite=Lax; Path=/",
            "__Host-id=value; Secure; Path=/; Domain=example.com",
            "__Host-id=value; Secure; Path=/app",
            "__Host-id=value; Secure",
        ):
            with self.subTest(header=header):
                self.assertIn(
                    "Invalid __Host- cookie configuration", self.messages(header)
                )
        self.assertIn(
            "Invalid __Secure- cookie configuration", self.messages("__Secure-id=value")
        )

    def test_max_age_takes_precedence_over_expires(self):
        old = "Wed, 01 Jan 2020 00:00:00 GMT"
        future = "Tue, 01 Jan 2097 00:00:00 GMT"
        cookie = self.parse(f"id=value; Expires={old}; Max-Age=600")
        self.assertEqual(cookie["max_age"], 600)
        self.assertFalse(cookie["expired"])
        deleted = self.analyze(f"id=value; Expires={future}; Max-Age=0")
        self.assertTrue(deleted["expired"])
        self.assertEqual(deleted["status"], "Expired / deleted")
        self.assertEqual(deleted["recommendations"], [])

    def test_invalid_dates_and_max_age_do_not_crash(self):
        cookie = self.parse("id=value; Expires=not-a-date; Max-Age=no")
        self.assertIsNone(cookie["expires"])
        self.assertIsNone(cookie["max_age"])
        self.assertEqual(cookie["type"], "Session")

    def test_raw_cookie_value_is_not_returned(self):
        secret = "synthetic-private-value-123"
        report = self.analyze(f'sessionid="{secret}"; Secure')
        self.assertEqual(report["value_analysis"]["length"], len(secret))
        self.assertNotIn(secret, json.dumps(report))

    def test_invalid_names_and_summary(self):
        self.assertIsNone(self.parse("invalid name=value"))
        self.assertIsNone(self.parse("invalid"))
        report = get_cookie_security(
            {
                "set-cookie": [
                    "id=value; Secure; HttpOnly; SameSite=Lax",
                    "id2=value",
                    "invalid",
                    "deleted=value; Max-Age=0",
                ]
            },
            "example.com",
        )
        self.assertEqual(report["unparsed_count"], 1)
        self.assertEqual(
            report["summary"], {"total": 3, "secure": 1, "http_only": 1, "review": 1}
        )

    def test_empty_headers(self):
        result = get_cookie_security({}, "example.com")
        self.assertEqual(result["cookies"], [])
        self.assertEqual(result["summary"]["total"], 0)


if __name__ == "__main__":
    unittest.main()


def test_extended_cookie_attributes_and_prefixes():
    parsed = parse_cookie(
        "__Host-Http-session=private-cookie-value; Secure; HttpOnly; Path=/; SameSite=Lax; Partitioned",
        "example.com",
        https=True,
    )
    result = analyze_cookie(parsed)
    assert result["prefix"] == "__Host-Http-"
    assert result["prefix_status"] == "Observed requirements met"
    assert result["partitioned"] is True
    assert result["findings"] == []
    assert "private-cookie-value" not in json.dumps(result)

    result = analyze_cookie(
        parse_cookie(
            "__Host-Http-session=secret; Domain=other.example; Path=invalid; Partitioned; Max-Age=oops; SameSite=Lax; SameSite=None",
            "example.com",
            "/app/login",
            https=False,
        )
    )
    assert set(result["prefix_requirements_missing"]) == {
        "Secure",
        "No Domain",
        "Explicit Path=/",
        "HTTPS response",
        "HttpOnly",
    }
    assert result["path_source"] == "Default"
    assert result["duplicate_attributes"] == ["samesite"]
    assert result["domain_matches_host"] is False
    assert result["invalid_max_age"]
    assert all(finding["recommendation"] for finding in result["findings"])
    messages = {finding["message"] for finding in result["findings"]}
    assert "Partitioned cookie requires Secure" in messages
    assert "Duplicate security-relevant cookie attributes" in messages
    assert "Invalid __Host-Http- cookie configuration" in messages
