"""Mocked OPTIONS and preflight; no real requests."""

import unittest
from unittest.mock import MagicMock, patch

from services.common import document_connection, http_client
from services.server_side import cors_preflight as cors


def response(status=204, **headers):
    return {
        "http_status": status,
        "headers": {k.replace("_", "-"): v for k, v in headers.items()},
    }


class PreflightTests(unittest.TestCase):
    def test_explicit_credential_prerequisites(self):
        result = cors.analyze_options(
            response(
                access_control_allow_origin=[cors.ORIGIN],
                access_control_allow_methods=["GET, PUT"],
                access_control_allow_headers=["Content-Type"],
                access_control_allow_credentials=["true"],
            ),
            True,
        )
        self.assertEqual(result["decision"], "sample_allowed")
        self.assertTrue(result["credentials_sample_allowed"])

    def test_wildcards_not_credentials(self):
        result = cors.analyze_options(
            response(
                access_control_allow_origin=["*"],
                access_control_allow_methods=["*"],
                access_control_allow_headers=["*"],
                access_control_allow_credentials=["true"],
            ),
            True,
        )
        self.assertEqual(result["decision"], "sample_allowed")
        self.assertFalse(result["credentials_sample_allowed"])

    def test_missing_and_invalid_allowance(self):
        for headers in (
            {},
            {
                "access_control_allow_origin": ["*"],
                "access_control_allow_methods": ["GET"],
                "access_control_allow_headers": ["Content-Type"],
            },
        ):
            self.assertEqual(
                cors.analyze_options(response(**headers), True)["decision"],
                "sample_not_allowed",
            )
        self.assertEqual(
            cors.analyze_options(
                response(access_control_allow_origin=["*", cors.ORIGIN]), True
            )["status"],
            "incomplete",
        )

    def test_stop_after_block_or_redirect(self):
        for code in (301, 403, 429, 503):
            with (
                self.subTest(code=code),
                patch.object(
                    cors, "fetch_options", return_value=response(code)
                ) as fetch,
            ):
                result = cors._run("https://example.com/")
                self.assertEqual(result["status"], "partial")
                fetch.assert_called_once_with("https://example.com/", False)

    def test_405_observation_and_preflight(self):
        with patch.object(
            cors, "fetch_options", side_effect=[response(405), response()]
        ):
            result = cors._run("https://example.com/")
        self.assertEqual(result["status"], "ok")
        self.assertEqual(result["probes"][0]["decision"], "options_not_supported")

    def test_transport_sends_only_options_and_no_credentials(self):
        connection = MagicMock()
        connection.getresponse.return_value.status = 204
        connection.getresponse.return_value.getheaders.return_value = [
            ("Allow", "GET, OPTIONS")
        ]
        with (
            patch.object(
                http_client, "resolve_public_addresses", return_value=["93.184.216.34"]
            ),
            patch.object(
                document_connection, "connect_document", return_value=connection
            ),
        ):
            report = cors.fetch_options("https://example.com/products", True)
        args, kwargs = connection.request.call_args
        self.assertEqual(args, ("OPTIONS", "/products"))
        self.assertEqual(kwargs["headers"]["Access-Control-Request-Method"], "PUT")
        self.assertNotIn("Cookie", kwargs["headers"])
        self.assertNotIn("Authorization", kwargs["headers"])
        self.assertEqual(report["headers"], {"allow": ["GET, OPTIONS"]})
        connection.close.assert_called_once()
        connection.getresponse.return_value.read.assert_not_called()

    def test_invalid_targets_rejected_before_network(self):
        for path in ("//example.org", "/?x=1", "/#foo", "/%zz"):
            with self.subTest(path=path), self.assertRaises(ValueError):
                cors.get_cors_preflight("example.com", path=path)
