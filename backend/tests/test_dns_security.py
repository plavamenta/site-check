"""Exercise DNS record parsing without sending DNS or HTTP requests."""

import unittest
from unittest.mock import patch

from services.dns import dns_security as service
from services.dns.doh_client import decode_txt


class DNSSecurityTests(unittest.TestCase):
    def setUp(self):
        self.query = self.enterContext(patch.object(service, "doh_query"))
        self.enterContext(
            patch(
                "services.common.provider_http.get",
                side_effect=AssertionError("Unexpected HTTP"),
            )
        )

    def records(self, *values, error=None):
        self.query.return_value = {
            "records": list(values),
            "error": error,
            "authenticated": False,
            "response_code": 0,
        }

    def test_txt_chunks_are_concatenated(self):
        self.assertEqual(decode_txt('"v=spf1 " "-all"'), "v=spf1 -all")
        self.records('"v=spf1 " "include:_spf.example.com " "-all"')
        result = service.check_spf("example.com")
        self.assertEqual(result["records"], ["v=spf1 include:_spf.example.com -all"])
        self.assertEqual(result["policy"], "Hard Fail")

    def test_spf_terminal_policies(self):
        for term, expected in (
            ("-all", "Hard Fail"),
            ("~all", "Soft Fail"),
            ("?all", "Neutral"),
            ("+all", "Pass All"),
            ("all", "Pass All"),
            ("redirect=example.net", "Other / redirect"),
        ):
            with self.subTest(term=term):
                self.records("unrelated TXT", "v=spf1 " + term)
                result = service.check_spf("example.com")
                self.assertEqual(result["status"], "Present")
                self.assertEqual(result["policy"], expected)

    def test_spf_multiple_and_unrelated_records(self):
        self.records("v=spf1 -all", "V=SPF1 ~all")
        result = service.check_spf("example.com")
        self.assertEqual(result["status"], "Multiple SPF records")
        self.assertIsNone(result["policy"])
        self.records("v=spf10 -all", "google-site-verification=abc")
        self.assertEqual(service.check_spf("example.com")["status"], "Not found")

    def test_dmarc_policy_and_subdomain_policy(self):
        for policy in ("none", "quarantine", "reject"):
            with self.subTest(policy=policy):
                self.records(f"v=DMARC1; p={policy}; sp=reject; pct=100")
                result = service.check_dmarc("example.com")
                self.assertEqual(result["status"], policy.capitalize())
                self.assertEqual(result["policy"], policy)
                self.assertEqual(result["subdomain_policy"], "reject")
        self.query.assert_called_with("_dmarc.example.com", "TXT")

    def test_dmarc_missing_and_invalid_policy(self):
        for record in ("v=DMARC1; rua=mailto:test@example.com", "v=DMARC1; p=invalid"):
            with self.subTest(record=record):
                self.records(record)
                self.assertEqual(
                    service.check_dmarc("example.com")["status"], "Invalid policy"
                )
        self.records("v=DMARC10; p=reject")
        self.assertEqual(service.check_dmarc("example.com")["status"], "Not found")

    def test_multiple_dmarc_records(self):
        self.records("v=DMARC1; p=reject", "v=DMARC1; p=none")
        result = service.check_dmarc("example.com")
        self.assertEqual(result["status"], "Multiple DMARC records")
        self.assertIsNone(result["policy"])

    def test_dkim_selector_and_key_record(self):
        self.records("v=DKIM1; k=rsa; p=ABC123", "unrelated TXT")
        result = service.check_dkim("example.com", "selector1")
        self.query.assert_called_once_with("selector1._domainkey.example.com", "TXT")
        self.assertEqual(result["status"], "Key record present")
        self.assertEqual(result["records"], ["v=DKIM1; k=rsa; p=ABC123"])

    def test_dkim_record_presence_is_not_signature_validation(self):
        self.records("v=DKIM1; p=")
        result = service.check_dkim("example.com", "selector1")
        self.assertEqual(result["records"], ["v=DKIM1; p="])
        # A published empty p= can signal revocation; do not assert a valid key.
        self.records("v=DKIM1; k=rsa")
        self.assertEqual(
            service.check_dkim("example.com", "selector1")["status"], "Not found"
        )

    def test_dkim_missing_or_invalid_selector_does_not_query(self):
        self.assertEqual(service.check_dkim("example.com")["status"], "Not verified")
        for selector in ("a.b", "x/y", "two words", "x" * 64):
            with self.subTest(selector=selector):
                with self.assertRaises(ValueError):
                    service.check_dkim("example.com", selector)
        self.query.assert_not_called()

    def test_dns_failure_is_not_a_missing_record(self):
        self.records(error="DNS request timed out")
        for check, args in (
            (service.check_spf, ("example.com",)),
            (service.check_dmarc, ("example.com",)),
            (service.check_dkim, ("example.com", "selector1")),
        ):
            with self.subTest(check=check.__name__):
                result = check(*args)
                self.assertEqual(result["status"], "Unavailable")
                self.assertEqual(result["error"], "DNS request timed out")


if __name__ == "__main__":
    unittest.main()
