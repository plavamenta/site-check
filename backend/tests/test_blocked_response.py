"""HTTP 403 evidence remains isolated from normal page assessment."""

import json
import unittest
from unittest.mock import patch

from services.server_side import security_headers
from services.server_side.blocked_response import (
    MAX_FIELDS,
    MAX_VALUE_LENGTH,
    describe_blocked_response,
)


def response(status=403, headers=None):
    return {
        "url": "http://example.com/",
        "protocol": "HTTP",
        "http_status": status,
        "connected_ip": "93.184.216.34",
        "headers": headers or {},
    }


class BlockedResponseTests(unittest.TestCase):
    def test_visible_fields_repeated_and_sensitive_values_hidden(self):
        report = describe_blocked_response(
            response(
                headers={
                    "server": ["nginx"],
                    "content-type": ["text/html"],
                    "set-cookie": ["session=private-token", "other=another-secret"],
                    "x-example-token": ["my-custom-secret"],
                    "content-security-policy": [
                        "script-src 'nonce-SecretNonce123' 'self'"
                    ],
                    "x-frame-options": ["DENY"],
                }
            ),
            "http://example.com/",
        )
        self.assertEqual(report["total_fields"], 7)
        self.assertEqual(report["fields"][0]["value"], "nginx")
        cookies = [field for field in report["fields"] if field["name"] == "set-cookie"]
        self.assertEqual(len(cookies), 2)
        self.assertTrue(
            all(field["redacted"] and field["value"] is None for field in cookies)
        )
        serialized = json.dumps(report)
        for secret in (
            "private-token",
            "another-secret",
            "my-custom-secret",
            "SecretNonce123",
        ):
            self.assertNotIn(secret, serialized)
        self.assertIn("nonce-[redacted]", serialized)
        self.assertIn("DENY", serialized)

    def test_bounded_display(self):
        report = describe_blocked_response(
            response(
                headers={
                    "server": ["a" * (MAX_VALUE_LENGTH + 1)],
                    "date": ["sample"] * MAX_FIELDS,
                }
            ),
            "http://example.com/",
        )
        self.assertEqual(report["total_fields"], MAX_FIELDS + 1)
        self.assertEqual(len(report["fields"]), MAX_FIELDS)
        self.assertTrue(report["truncated"])
        self.assertEqual(len(report["fields"][0]["value"]), MAX_VALUE_LENGTH)
        self.assertTrue(report["fields"][0]["truncated"])

    def test_no_evidence_for_other_statuses(self):
        for status in (200, 401, 404, 429, 500):
            with self.subTest(status=status):
                self.assertIsNone(
                    describe_blocked_response(response(status), "http://example.com/")
                )
        self.assertIsNone(describe_blocked_response(None, "http://example.com/"))

    def test_403_does_not_become_normal_page_analysis(self):
        data = response(
            headers={
                "content-security-policy": ["default-src 'none'"],
                "x-frame-options": ["DENY"],
                "set-cookie": ["secret=private"],
            }
        )
        redirects = {"http": {"completed": True, "downgrade": False}, "https": {}}
        with (
            patch.object(
                security_headers, "get_https_redirects", return_value=(redirects, data)
            ),
            patch.object(security_headers, "analyze_headers") as headers,
            patch.object(security_headers, "get_cookie_security") as cookies,
        ):
            report = security_headers._fetch_security_headers(
                "example.com", scheme="http"
            )
        self.assertEqual(report["status"], "partial")
        self.assertEqual(report["http_status"], 403)
        self.assertEqual(report["access_status"], "Access forbidden")
        for field in (
            "security_headers",
            "summary",
            "cookie_security",
            "response_policies",
        ):
            self.assertIsNone(report[field])
        self.assertEqual(report["blocked_response_headers"]["total_fields"], 3)
        headers.assert_not_called()
        cookies.assert_not_called()
