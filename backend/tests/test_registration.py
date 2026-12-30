"""Offline regression tests for RNIDS WHOIS and RDAP registration parsing."""

import json
import unittest
from types import SimpleNamespace
from unittest.mock import Mock, patch

from services.common.ttl_cache import TTLCache
from services.domain import domain_info as rdap
from services.domain import whois_info as whois

WHOIS_RECORD = """% This is a synthetic registration record
Domain name: example.rs
Domain status: Active https://example.com/status
Domain status: Active
Domain status: clientTransferProhibited
Registration date: 15.01.2020 12:30:00
Modification date: 15.07.2021 12:00:00
Expiration date: 15.01.2090
Registrar: Example: Registrar
Registrant: Synthetic private contact
"""


class WHOISParsingTests(unittest.TestCase):
    def test_date_parsing_and_timezone(self):
        self.assertEqual(
            whois.parse_whois_date("15.01.2020 12:30:00"), "2020-01-15T11:30:00+00:00"
        )
        self.assertEqual(
            whois.parse_whois_date("15.07.2020 12:30:00"), "2020-07-15T10:30:00+00:00"
        )
        self.assertEqual(
            whois.parse_whois_date("15.01.2090"), "2090-01-14T23:00:00+00:00"
        )
        for value in (None, "", "not-a-date", "31.02.2020"):
            with self.subTest(value=value):
                self.assertIsNone(whois.parse_whois_date(value))

    def test_fields_and_statuses(self):
        result = whois.parse_whois(WHOIS_RECORD)
        self.assertEqual(result["registered_domain"], "example.rs")
        self.assertEqual(result["registrar"], "Example: Registrar")
        self.assertEqual(
            result["domain_status"], ["Active", "clientTransferProhibited"]
        )
        self.assertEqual(result["registration_date"], "2020-01-15T11:30:00+00:00")
        self.assertEqual(result["last_updated"], "2021-07-15T10:00:00+00:00")
        self.assertIsInstance(result["domain_age"], (int, float))
        self.assertNotIn("Synthetic private contact", json.dumps(result))

    def test_missing_fields(self):
        result = whois.parse_whois("% comment\nDomain name: example.rs")
        self.assertIsNone(result["registration_date"])
        self.assertIsNone(result["registrar"])
        self.assertIsNone(result["domain_age"])
        self.assertEqual(result["domain_status"], [])

    def test_unexpected_domain_is_rejected(self):
        self.enterContext(
            patch.object(
                whois,
                "CACHE",
                TTLCache(ttl=3600, max_entries=256, cacheable=lambda result: True),
            )
        )
        with patch.object(whois, "query_whois", return_value="Domain name: other.rs"):
            with self.assertRaisesRegex(ValueError, "unexpected domain"):
                whois.lookup_rs_registration("example.rs")

    def test_successful_lookup_is_cached(self):
        self.enterContext(
            patch.object(
                whois,
                "CACHE",
                TTLCache(ttl=3600, max_entries=256, cacheable=lambda result: True),
            )
        )
        with patch.object(whois, "query_whois", return_value=WHOIS_RECORD) as query:
            first = whois.lookup_rs_registration("example.rs")
            self.assertFalse(first["cached"])
            self.assertEqual(
                {**first, "cached": True}, whois.lookup_rs_registration("example.rs")
            )
            query.assert_called_once_with("example.rs")


class RDAPParsingTests(unittest.TestCase):
    def setUp(self):
        self.data = {
            "events": [
                {"eventAction": "registration", "eventDate": "2020-01-01T00:00:00Z"},
                {"eventAction": "expiration", "eventDate": "2090-01-01T00:00:00Z"},
                {"eventAction": "last changed", "eventDate": "2021-06-01T00:00:00Z"},
            ],
            "entities": [
                {
                    "roles": ["registrant"],
                    "vcardArray": [
                        "vcard",
                        [["fn", {}, "text", "Synthetic private contact"]],
                    ],
                },
                {
                    "roles": ["registrar"],
                    "vcardArray": ["vcard", [["fn", {}, "text", "Example Registrar"]]],
                },
            ],
            "status": ["active", "client transfer prohibited"],
        }
        self.enterContext(
            patch.object(
                rdap,
                "extract_domain",
                return_value=SimpleNamespace(
                    top_domain_under_public_suffix="example.com"
                ),
            )
        )
        self.enterContext(
            patch.object(
                rdap, "get_rdap_server", return_value="https://rdap.example.com"
            )
        )
        self.http = self.enterContext(patch.object(rdap.provider_http, "get"))

    def test_event_and_registrar_helpers(self):
        self.assertEqual(
            rdap.get_event(self.data, "registration"), "2020-01-01T00:00:00Z"
        )
        self.assertIsNone(rdap.get_event({}, "registration"))
        self.assertEqual(rdap.get_registrar(self.data), "Example Registrar")
        self.assertIsNone(rdap.get_registrar({"entities": [{"roles": ["registrar"]}]}))
        self.assertIsNone(rdap.calculate_domain_age("not-a-date"))
        self.assertIsNone(rdap.calculate_domain_age(None))

    def test_response_mapping(self):
        self.http.return_value = Mock(
            status_code=200, json=Mock(return_value=self.data)
        )
        result = rdap.get_rdap_domain_info("www.example.com")
        self.assertIsNone(result["error"])
        self.assertEqual(result["registered_domain"], "example.com")
        self.assertEqual(result["registrar"], "Example Registrar")
        self.assertEqual(result["registration_date"], "2020-01-01T00:00:00Z")
        self.assertEqual(result["expiration_date"], "2090-01-01T00:00:00Z")
        self.assertEqual(result["last_updated"], "2021-06-01T00:00:00Z")
        self.assertEqual(result["domain_status"], self.data["status"])
        self.assertIsInstance(result["domain_age"], (int, float))
        self.assertNotIn("Synthetic private contact", json.dumps(result))
        self.http.assert_called_once_with(
            "https://rdap.example.com/domain/example.com",
            headers={"Accept": "application/rdap+json"},
            timeout=10,
            allow_redirects=False,
        )

    def test_partial_response(self):
        self.http.return_value = Mock(status_code=200, json=Mock(return_value={}))
        result = rdap.get_rdap_domain_info("example.com")
        self.assertIsNone(result["registration_date"])
        self.assertIsNone(result["registrar"])
        self.assertEqual(result["domain_status"], [])

    def test_http_status_observations(self):
        for code, expected in (
            (404, "Domain registration not found"),
            (429, "RDAP rate limit exceeded"),
            (503, "RDAP returned HTTP 503"),
        ):
            with self.subTest(code=code):
                self.http.return_value = Mock(status_code=code)
                self.assertEqual(
                    rdap.get_rdap_domain_info("example.com")["error"], expected
                )

    def test_whois_fallback_only_for_rs(self):
        with (
            patch.object(rdap, "get_rdap_domain_info") as lookup,
            patch.object(
                rdap,
                "get_rs_whois_info",
                return_value={"registration_source": "WHOIS (RNIDS)"},
            ) as fallback,
        ):
            lookup.return_value = {
                "registered_domain": "example.rs",
                "error": "Unavailable",
            }
            self.assertEqual(
                rdap.get_domain_info("example.rs")["registration_source"],
                "WHOIS (RNIDS)",
            )
            fallback.assert_called_once_with("example.rs")
            fallback.reset_mock()
            lookup.return_value = {
                "registered_domain": "example.com",
                "error": "Unavailable",
            }
            self.assertEqual(
                rdap.get_domain_info("example.com")["registration_source"], "RDAP"
            )
            fallback.assert_not_called()


if __name__ == "__main__":
    unittest.main()
