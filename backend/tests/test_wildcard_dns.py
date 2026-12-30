import unittest
from types import SimpleNamespace
from unittest.mock import patch

import dns.exception
import dns.resolver

from services.discovery import wildcard_dns as wd

NAMES = ("one.example.com", "two.example.com", "three.example.com")


class Resolver:
    def __init__(self, reply):
        self.reply = reply
        self.calls = []

    def resolve(self, name, record_type, **kwargs):
        self.calls.append((name, record_type))
        assert name.endswith(".")
        assert kwargs["search"] is False
        assert 0 < kwargs["lifetime"] <= 2
        values = self.reply(name, record_type)
        if isinstance(values, BaseException):
            raise values
        return [SimpleNamespace(to_text=lambda value=value: value) for value in values]


def run(reply):
    resolvers = {}

    def create(key, **kwargs):
        resolver = Resolver(lambda name, kind: reply(key, name, kind))
        resolvers[key] = resolver
        return resolver

    with (
        patch.object(wd, "create_named_resolver", create),
        patch.object(wd, "sample_names", return_value=NAMES),
    ):
        report = wd.run_lookup("example.com")
    assert set(resolvers) == {"cloudflare", "google"}
    assert all(len(resolver.calls) == 6 for resolver in resolvers.values())
    return report


class WildcardDNSTests(unittest.TestCase):
    def test_stable_ipv4(self):
        report = run(
            lambda key, name, kind: (
                ["192.0.2.1", "192.0.2.1"] if kind == "A" else dns.resolver.NoAnswer()
            )
        )
        assert report["status"] == "observed"
        assert report["signature"] == {"ipv4": ["192.0.2.1"], "ipv6": []}

    def test_dual_stack_order_and_normalization(self):
        def reply(key, name, kind):
            if kind == "AAAA":
                return ["2001:db8::1" if key == "google" else "2001:0db8::1"]
            return (
                ["192.0.2.1", "192.0.2.2"]
                if key == "google"
                else ["192.0.2.2", "192.0.2.1"]
            )

        report = run(reply)
        assert report["status"] == "observed"
        assert report["signature"] == {
            "ipv4": ["192.0.2.1", "192.0.2.2"],
            "ipv6": ["2001:db8::1"],
        }

    def test_rotating_addresses(self):
        report = run(
            lambda key, name, kind: (
                ["192.0.2.1" if name.startswith("one.") else "192.0.2.2"]
                if kind == "A"
                else dns.resolver.NoAnswer()
            )
        )
        assert report["status"] == "observed"
        assert report["signature"] is None

    def test_negative_answers(self):
        for error in (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
            with self.subTest(error=error):
                report = run(lambda key, name, kind: error())
                assert report["status"] == "not_observed"
                assert report["signature"] is None

    def test_resolvers_disagree(self):
        report = run(
            lambda key, name, kind: (
                dns.resolver.NXDOMAIN()
                if key == "google"
                else ["192.0.2.1"]
                if kind == "A"
                else dns.resolver.NoAnswer()
            )
        )
        assert report["status"] == "inconclusive"
        assert report["signature"] is None

    def test_timeout_is_not_negative_answer(self):
        report = run(
            lambda key, name, kind: (
                dns.exception.Timeout() if key == "google" else dns.resolver.NoAnswer()
            )
        )
        assert report["status"] == "inconclusive"
        assert report["signature"] is None

    def test_conflicting_record_types(self):
        report = run(
            lambda key, name, kind: (
                ["192.0.2.1"] if kind == "A" else dns.resolver.NXDOMAIN()
            )
        )
        assert report["status"] == "inconclusive"

    def test_invalid_address(self):
        report = run(
            lambda key, name, kind: (
                ["not-an-ip"] if kind == "A" else dns.resolver.NoAnswer()
            )
        )
        assert report["status"] == "inconclusive"

    def test_budget_exhaustion(self):
        resolver = Resolver(lambda name, kind: ["192.0.2.1"])
        result = wd.inspect_sample(resolver, "one.example.com", -1)
        assert result["status"] == "incomplete"
        assert not resolver.calls

    def test_sample_names(self):
        names = wd.sample_names("example.com")
        assert len(set(names)) == 3
        assert all(name.endswith(".example.com") for name in names)
        assert all(len(name.split(".")[0]) == 26 for name in names)

    def test_invalid_scope(self):
        for scope in ("", "localhost", "https://example.com", "*.example.com"):
            with self.subTest(scope=scope), self.assertRaises(ValueError):
                wd.get_wildcard_dns(scope)

    def test_long_scope(self):
        scope = ".".join(["a" * 63, "b" * 63, "c" * 63, "d" * 55, "com"])
        with patch.object(
            wd, "run_lookup", side_effect=AssertionError("Unexpected lookup")
        ):
            report = wd.get_wildcard_dns(scope)
        assert report["status"] == "inconclusive"
        assert "too long" in report["note"]

    def test_successful_result_cached(self):
        cache = wd.TTLCache(
            ttl=300,
            max_entries=5,
            cacheable=lambda report: report["status"] == "observed",
        )
        calls = []

        def lookup(scope):
            calls.append(scope)
            return {"scope": scope, "status": "observed"}

        with patch.object(wd, "CACHE", cache), patch.object(wd, "run_lookup", lookup):
            first = wd.get_wildcard_dns("EXAMPLE.COM.")
            assert first["cached"] is False
            assert wd.get_wildcard_dns("example.com") == {**first, "cached": True}
        assert calls == ["example.com"]

    def test_inconclusive_results_not_cached(self):
        cache = wd.TTLCache(
            ttl=300,
            max_entries=5,
            cacheable=lambda report: report["status"] != "inconclusive",
        )
        calls = []

        def lookup(scope):
            calls.append(scope)
            return {"status": "inconclusive"}

        with patch.object(wd, "CACHE", cache), patch.object(wd, "run_lookup", lookup):
            wd.get_wildcard_dns("example.com")
            wd.get_wildcard_dns("example.com")
        assert len(calls) == 2
