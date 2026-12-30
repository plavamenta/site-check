import unittest

from services.server_side.response_insights import (
    alt_svc_observations,
    analyze_response_insights,
    banner_observations,
    hsts_observations,
)


class ResponseInsightsTests(unittest.TestCase):
    def test_explicit_technology_names_versions_only(self):
        data = banner_observations(
            {
                "server": ["nginx/1.26.3"],
                "x-powered-by": ["PHP/8.4.1", "Express"],
                "set-cookie": ["secret=do-not-return"],
            }
        )
        self.assertEqual(len(data["technologies"]), 3)
        self.assertTrue(data["headers"][0]["version_disclosed"])
        self.assertNotIn("secret", str(data))
        self.assertFalse(data["headers"][2]["version_disclosed"])

    def test_provider_name_does_not_infer_product_version(self):
        result = banner_observations(
            {"server": ["Cloudflare"], "x-generator": ["unknown-system"]}
        )
        self.assertEqual(len(result["technologies"]), 1)
        self.assertIsNone(result["technologies"][0]["version"])

    def test_no_substring_detection(self):
        self.assertEqual(
            banner_observations({"server": ["notnginx"]})["technologies"], []
        )

    def test_h2_and_h3_advertised(self):
        data = alt_svc_observations(
            {"alt-svc": ['h3=":443"; ma=86400, h2=":443"; ma=3600']}
        )
        self.assertEqual(data["http2"], "advertised")
        self.assertEqual(data["http3"], "advertised")

    def test_draft_not_stable_h3(self):
        data = alt_svc_observations({"alt-svc": ['h3-29=":443"']})
        self.assertEqual(data["http3"], "not_advertised")
        self.assertEqual(data["draft_http3"], ["h3-29"])

    def test_clear_expired_and_invalid(self):
        self.assertEqual(
            alt_svc_observations({"alt-svc": ["clear"]})["status"], "cleared"
        )
        self.assertEqual(
            alt_svc_observations({"alt-svc": ['h3=":443"; ma=0']})["http3"],
            "not_advertised",
        )
        self.assertEqual(
            alt_svc_observations({"alt-svc": ['h3=":443"; ma=3'], "age": ["3"]})[
                "http3"
            ],
            "not_advertised",
        )
        for value in ['h3=":443', 'h3=":0"', 'h3=":443"; ma=bad', 'clear, h3=":443"']:
            self.assertEqual(
                alt_svc_observations({"alt-svc": [value]})["http3"], "unknown"
            )
        self.assertEqual(alt_svc_observations({})["http3"], "not_advertised")

    def test_hsts_valid_header_vs_list(self):
        result = hsts_observations(
            {
                "strict-transport-security": [
                    "max-age=31536000; includeSubDomains; preload"
                ]
            },
            True,
        )
        self.assertTrue(result["header_requirements_met"])
        self.assertNotIn("preloaded", result)

    def test_hsts_duplicate_and_http_not_valid(self):
        headers = {"strict-transport-security": ["max-age=0; max-age=31536000"]}
        self.assertEqual(hsts_observations(headers, True)["status"], "invalid")
        self.assertEqual(hsts_observations(headers, False)["status"], "not_applicable")
        self.assertEqual(hsts_observations({}, True)["status"], "not_observed")

    def test_hsts_missing_directives_or_max_age_zero(self):
        report = hsts_observations(
            {"strict-transport-security": ["max-age=0; preload"]}, True
        )
        self.assertEqual(report["status"], "disabled")
        self.assertFalse(report["header_requirements_met"])

    def test_no_response_is_unavailable(self):
        self.assertIsNone(analyze_response_insights(None))
        result = analyze_response_insights({"headers": {}, "protocol": "HTTPS"})
        self.assertEqual(result["hsts"]["status"], "not_observed")

    def test_core_analysis_reuses_existing_response_without_new_fetch(self):
        from unittest.mock import patch

        from services.server_side import security_headers as core

        response = {
            "url": "https://example.com/",
            "http_status": 200,
            "protocol": "HTTPS",
            "connected_ip": "8.8.8.8",
            "headers": {"server": ["nginx/1.26.3"], "alt-svc": ['h3=":443"']},
        }
        redirects = {"https": {"completed": True, "downgrade": False}}
        with patch.object(
            core, "get_https_redirects", return_value=(redirects, response)
        ) as trace:
            result = core._fetch_security_headers("example.com")
            trace.assert_called_once_with("example.com", "/", scheme="https")
        self.assertEqual(
            result["response_insights"]["http_protocols"]["http3"], "advertised"
        )

    def test_partial_response_is_not_labeled_complete(self):
        from unittest.mock import patch

        from services.server_side import security_headers as core

        response = {
            "url": "https://example.com/",
            "http_status": 403,
            "protocol": "HTTPS",
            "connected_ip": "8.8.8.8",
            "headers": {"server": ["Cloudflare"]},
        }
        with patch.object(core, "get_https_redirects", return_value=({}, response)):
            result = core._fetch_security_headers("example.com")
        self.assertEqual(result["status"], "partial")
        self.assertIsNone(result["security_headers"])
        self.assertEqual(
            result["response_insights"]["information_disclosure"]["technologies"][0][
                "product"
            ],
            "Cloudflare",
        )
