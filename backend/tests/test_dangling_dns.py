"""Offline tests for DNS-only dangling CNAME indicators."""

import unittest
from types import SimpleNamespace
from unittest.mock import Mock, patch

import dns.exception
import dns.resolver

from services.common.ttl_cache import TTLCache
from services.discovery import dangling_dns as audit

HOST = "app.example.com"
DOMAIN = "example.com"
TARGET = "service.example.net"


class SyntheticNXDOMAIN(dns.resolver.NXDOMAIN):
    def __init__(self, name):
        super().__init__("Synthetic NXDOMAIN")
        self.name = name

    @property
    def canonical_name(self):
        return self.name + "."


class RRSet(list):
    def __init__(self, name, *targets):
        super().__init__(SimpleNamespace(target=target + ".") for target in targets)
        self.name = name + "."


def alias(name, target):
    return SimpleNamespace(canonical_name=name + ".", rrset=RRSet(name, target))


def nodata(name):
    return SimpleNamespace(canonical_name=name + ".", rrset=None)


class ResolverTests(unittest.TestCase):
    def setUp(self):
        self.resolver = Mock()
        self.enterContext(
            patch.object(audit, "create_named_resolver", return_value=self.resolver)
        )
        self.enterContext(
            patch(
                "socket.getaddrinfo",
                side_effect=AssertionError("Unexpected system DNS"),
            )
        )
        self.enterContext(
            patch(
                "socket.create_connection",
                side_effect=AssertionError("Unexpected connection"),
            )
        )

    def inspect(self, *answers):
        self.resolver.resolve.side_effect = list(answers)
        return audit.inspect_resolver(HOST, "cloudflare", "Cloudflare")

    def test_observed_cname_then_nxdomain(self):
        result = self.inspect(alias(HOST, TARGET), SyntheticNXDOMAIN(TARGET))
        self.assertEqual(result["status"], "nxdomain")
        self.assertEqual(result["chain"], [{"hostname": HOST, "target": TARGET}])
        self.assertEqual(result["terminal"], TARGET)
        self.assertEqual(
            [call.args[0] for call in self.resolver.resolve.call_args_list],
            [HOST + ".", TARGET + "."],
        )
        for call in self.resolver.resolve.call_args_list:
            self.assertEqual(call.args[1], "CNAME")
            self.assertFalse(call.kwargs["search"])
            self.assertFalse(call.kwargs["raise_on_no_answer"])

    def test_initial_nxdomain_is_not_alias(self):
        result = self.inspect(SyntheticNXDOMAIN(HOST))
        self.assertEqual(result["status"], "nxdomain")
        self.assertEqual(result["chain"], [])

    def test_alias_terminal_exists(self):
        result = self.inspect(alias(HOST, TARGET), nodata(TARGET))
        self.assertEqual(result["status"], "exists")
        self.assertEqual(result["terminal"], TARGET)
        self.assertEqual(len(result["chain"]), 1)

    def test_nodata_not_nxdomain(self):
        result = self.inspect(nodata(HOST))
        self.assertEqual(result["status"], "exists")
        self.assertFalse(result["chain"])

    def test_unobserved_canonical_name_is_incomplete(self):
        result = self.inspect(SyntheticNXDOMAIN(TARGET))
        self.assertEqual(result["status"], "incomplete")
        self.assertFalse(result["chain"])

    def test_timeout_is_not_nxdomain(self):
        result = self.inspect(alias(HOST, TARGET), dns.exception.Timeout())
        self.assertEqual(result["status"], "incomplete")
        self.assertIn("timed out", result["error"])

    def test_dns_error_is_incomplete(self):
        result = self.inspect(dns.exception.DNSException("Synthetic failure"))
        self.assertEqual(result["status"], "incomplete")

    def test_loop_stops(self):
        result = self.inspect(alias(HOST, TARGET), alias(TARGET, HOST))
        self.assertIn("loop", result["error"].lower())
        self.assertEqual(self.resolver.resolve.call_count, 2)

    def test_limit_stops(self):
        names = [HOST] + [f"hop{i}.example.net" for i in range(audit.MAX_HOPS + 1)]
        result = self.inspect(*(alias(a, b) for a, b in zip(names, names[1:])))
        self.assertEqual(result["status"], "incomplete")
        self.assertEqual(len(result["chain"]), audit.MAX_HOPS)
        self.assertEqual(self.resolver.resolve.call_count, audit.MAX_HOPS + 1)

    def test_wrong_owner_is_rejected(self):
        result = self.inspect(
            SimpleNamespace(
                canonical_name=HOST + ".", rrset=RRSet("other.example.com", TARGET)
            )
        )
        self.assertEqual(result["status"], "incomplete")

    def test_ambiguous_cname_is_rejected(self):
        result = self.inspect(
            SimpleNamespace(
                canonical_name=HOST + ".",
                rrset=RRSet(HOST, TARGET, "other.example.net"),
            )
        )
        self.assertEqual(result["status"], "incomplete")


def observation(label, status, target=None):
    return {
        "resolver": label,
        "status": status,
        "chain": [{"hostname": HOST, "target": target}] if target else [],
        "terminal": target or HOST,
        "error": None,
    }


class AssessmentTests(unittest.TestCase):
    def assess(self, status1, status2, target1=None, target2=None):
        return audit.assess_reports(
            DOMAIN,
            HOST,
            [
                observation("Cloudflare", status1, target1),
                observation("Google", status2, target2),
            ],
        )

    def test_dual_agreement_for_dangling_indicator(self):
        result = self.assess("nxdomain", "nxdomain", TARGET, TARGET)
        self.assertEqual(result["status"], "potential_dangling")
        self.assertEqual(result["severity"], "review")
        self.assertIn("does not establish", result["note"])

    def test_no_cname_hostname_absent(self):
        self.assertEqual(
            self.assess("nxdomain", "nxdomain")["status"],
            "hostname_not_found",
        )

    def test_no_cname_existing(self):
        self.assertEqual(self.assess("exists", "exists")["status"], "no_cname")

    def test_target_exists(self):
        self.assertEqual(
            self.assess("exists", "exists", TARGET, TARGET)["status"],
            "target_exists",
        )

    def test_mixed_status_is_inconclusive(self):
        self.assertEqual(
            self.assess("nxdomain", "exists", TARGET, TARGET)["status"],
            "inconclusive",
        )

    def test_mismatched_chains_are_inconclusive(self):
        self.assertEqual(
            self.assess("nxdomain", "nxdomain", TARGET, "other.example.net")["status"],
            "inconclusive",
        )

    def test_failed_resolver_is_inconclusive(self):
        self.assertEqual(
            self.assess("nxdomain", "incomplete", TARGET, TARGET)["status"],
            "inconclusive",
        )


class ScopeAndCacheTests(unittest.TestCase):
    def setUp(self):
        cache = TTLCache(
            ttl=60,
            max_entries=4,
            cacheable=lambda report: report["status"] != "inconclusive",
        )
        self.enterContext(patch.object(audit, "CACHE", cache))
        self.lookup = self.enterContext(patch.object(audit, "run_lookup"))

    def test_out_of_scope_never_looked_up(self):
        for host in (
            "notexample.com",
            "example.com.example.net",
            "https://example.com",
        ):
            with self.subTest(host=host):
                with self.assertRaises(ValueError):
                    audit.get_dangling_dns(DOMAIN, host)
        self.lookup.assert_not_called()

    def test_complete_result_cached_by_hostname(self):
        self.lookup.return_value = {"status": "no_cname"}
        audit.get_dangling_dns(DOMAIN, HOST)
        audit.get_dangling_dns(DOMAIN, HOST)
        self.lookup.assert_called_once_with(DOMAIN, HOST)
        audit.get_dangling_dns(DOMAIN, DOMAIN)
        self.assertEqual(self.lookup.call_count, 2)

    def test_incomplete_result_not_cached(self):
        self.lookup.return_value = {"status": "inconclusive"}
        audit.get_dangling_dns(DOMAIN, HOST)
        audit.get_dangling_dns(DOMAIN, HOST)
        self.assertEqual(self.lookup.call_count, 2)


if __name__ == "__main__":
    unittest.main()
