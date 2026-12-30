"""Offline cache policy, isolation and concurrency regression tests."""

from concurrent.futures import Future, ThreadPoolExecutor
from threading import Event
from unittest.mock import Mock

import pytest

from routers import discovery
from services.common import ttl_cache
from services.common.ttl_cache import TTLCache
from services.discovery import reverse_ip, subdomains
from services.dns.dns_comparison import create_comparison_cache
from services.domain import domain_info
from services.reputation import virustotal_reputation as vt
from services.reputation.cache import create_reputation_cache
from services.server_side import cache as server_cache
from services.server_side import (
    cors_analysis,
    public_documents,
    security_headers,
    tls_capabilities,
)


def cache(**kwargs):
    return TTLCache(
        ttl=60, max_entries=2, cacheable=lambda r: r["status"] == "ok", **kwargs
    )


def report(value=1):
    return {"status": "ok", "value": [value], "checked_at": "2026-01-01T00:00:00Z"}


def test_ttl_starts_after_fetch_and_expires_on_time(monkeypatch):
    clock = [100.0]
    monkeypatch.setattr(ttl_cache, "monotonic", lambda: clock[0])
    c = cache()

    def fetch():
        clock[0] += 20
        return report()

    assert not c.get_or_fetch("a", fetch)["cached"]
    clock[0] = 179.99
    assert c.get_or_fetch("a", lambda: pytest.fail("premature expiry"))["cached"]
    clock[0] = 180.0
    assert c.get_or_fetch("a", lambda: report(2)) == {**report(2), "cached": False}


def test_lru_capacity_and_nested_snapshot_isolation():
    c = cache()
    original = report()
    c.get_or_fetch("a", lambda: original)["value"].append(99)
    original["value"].append(100)
    c.get_or_fetch("b", lambda: report(2))
    hit = c.get_or_fetch("a", lambda: pytest.fail("cache miss"))
    assert hit == {**report(), "cached": True}
    hit["value"].append(101)
    c.get_or_fetch("c", lambda: report(3))
    assert c.get_or_fetch("a", lambda: pytest.fail("recently used entry evicted"))[
        "value"
    ] == [1]
    assert not c.get_or_fetch("b", lambda: report(4))["cached"]


def test_raw_value_cache_preserves_list_shape_and_isolation():
    c = TTLCache(ttl=60, max_entries=1, cacheable=bool, mark_cached=False)
    items = [[["com"], ["https://rdap.example.com/"]]]
    first = c.get_or_fetch("iana", lambda: items)
    first[0][0].append("net")
    assert c.get_or_fetch("iana", lambda: pytest.fail("unexpected fetch")) == [
        [["com"], ["https://rdap.example.com/"]]
    ]


def test_failed_refresh_evicts_old_result_and_retry_is_live():
    c = cache()
    c.get_or_fetch("a", report)
    failure = {"status": "rate_limited", "error": "quota"}
    assert c.get_or_fetch("a", lambda: failure, refresh=True) == {
        **failure,
        "cached": False,
    }
    assert c.get_or_fetch("a", lambda: report(2)) == {**report(2), "cached": False}


@pytest.mark.parametrize("raises", [False, True])
def test_concurrent_same_key_waits_and_can_retry_after_exception(monkeypatch, raises):
    c = cache()
    started, release, joined = Event(), Event(), Event()

    class ObservedFuture(Future):
        def result(self, timeout=None):
            joined.set()
            return super().result(timeout=3)

    monkeypatch.setattr(ttl_cache, "Future", ObservedFuture)

    def fetch():
        started.set()
        assert release.wait(3)
        if raises:
            raise ValueError("provider failed")
        return report()

    with ThreadPoolExecutor(max_workers=2) as pool:
        first = pool.submit(c.get_or_fetch, "a", fetch)
        try:
            assert started.wait(3)
            second = pool.submit(
                c.get_or_fetch,
                "a",
                lambda: pytest.fail("duplicate fetch"),
                refresh=True,
            )
            assert joined.wait(3)
        finally:
            release.set()

        if raises:
            for task in (first, second):
                with pytest.raises(ValueError, match="provider failed"):
                    task.result(timeout=3)
            assert not c.get_or_fetch("a", report)["cached"]
        else:
            owner, waiter = first.result(timeout=3), second.result(timeout=3)
            assert owner == waiter == {**report(), "cached": False}
            waiter["value"].append(99)
            assert owner["value"] == [1]
            assert c.get_or_fetch("a", lambda: pytest.fail("cache miss")) == {
                **report(),
                "cached": True,
            }


def test_slow_virustotal_target_does_not_block_independent_target(monkeypatch):
    started, release = Event(), Event()

    def fetch(target, kind):
        if target == "slow.example.com":
            started.set()
            assert release.wait(3)
        return {"status": "ok", "target": target, "kind": kind}

    monkeypatch.setattr(vt, "_cache", create_reputation_cache())
    monkeypatch.setattr(vt, "_fetch_virustotal_reputation", fetch)
    with ThreadPoolExecutor(max_workers=2) as pool:
        slow = pool.submit(vt.get_virustotal_reputation, "slow.example.com")
        try:
            assert started.wait(3)
            fast = pool.submit(vt.get_virustotal_reputation, "fast.example.com")
            assert fast.result(timeout=2)["target"] == "fast.example.com"
            assert not slow.done()
        finally:
            release.set()
        assert slow.result(timeout=3)["target"] == "slow.example.com"


@pytest.mark.parametrize(
    "status",
    ["ok", "no_data", "partial", "error", "unavailable", "blocked", "rate_limited"],
)
def test_reputation_cache_preserves_provider_status_policies(status):
    for statuses in (("ok", "no_data"), ("ok",)):
        c = create_reputation_cache(statuses)
        fetch = Mock(return_value={"status": status})
        assert not c.get_or_fetch("a", fetch)["cached"]
        assert c.get_or_fetch("a", fetch)["cached"] == (status in statuses)
        assert fetch.call_count == (1 if status in statuses else 2)


@pytest.mark.parametrize(
    "addresses,errors,expected",
    [
        (["8.8.8.8"], {}, True),
        ([], {}, False),
        (["8.8.8.8"], {"AAAA": "Timeout"}, False),
    ],
)
def test_dns_comparison_preserves_cache_policy(addresses, errors, expected):
    c = create_comparison_cache()
    fetch = Mock(
        return_value={
            "resolvers": [{"errors": errors}],
            "unique_ipv4": addresses,
            "unique_ipv6": [],
        }
    )
    assert not c.get_or_fetch("example.com", fetch)["cached"]
    assert c.get_or_fetch("example.com", fetch)["cached"] == expected


def test_subfinder_scope_keys_and_api_cache_provenance(monkeypatch):
    monkeypatch.setattr(
        subdomains,
        "CACHE",
        TTLCache(ttl=3600, max_entries=128, cacheable=lambda _: True),
    )

    def run(scope):
        return {
            "total_found": 1,
            "retained_count": 1,
            "subdomains": ["www." + scope],
            "details": {"www." + scope: []},
            "truncated": False,
            "source_counts": {},
            "dynamic_count": 0,
            "snapshot_id": "a" * 32,
            "checked_at": "2026-01-01T00:00:00Z",
        }

    fetch = Mock(side_effect=run)
    monkeypatch.setattr(subdomains, "run_subfinder", fetch)
    first = discovery.subdomain_info("shop.example.com")
    second = discovery.subdomain_info("shop.example.com")
    parent = discovery.subdomain_info("example.com")
    assert first["status"] == second["status"] == parent["status"] == "ok"
    assert first["cached"] is False and second["cached"] is True
    assert second["checked_at"] == first["checked_at"]
    assert parent["cached"] is False
    assert parent["data"]["subdomains"] == ["www.example.com"]
    assert fetch.call_count == 2


def test_reverse_ip_failure_is_not_cached_and_success_exposes_cache_flag(monkeypatch):
    monkeypatch.setattr(
        reverse_ip,
        "CACHE",
        TTLCache(ttl=3600, max_entries=256, cacheable=lambda _: True),
    )
    fetch = Mock(
        side_effect=[
            reverse_ip.ServiceFailure(
                "VirusTotal API quota exceeded",
                reverse_ip.S.RATE_LIMITED,
                "PROVIDER_RATE_LIMIT",
            ),
            {"domains": ["example.com"], "checked_at": "2026-01-01T00:00:00Z"},
        ]
    )
    monkeypatch.setattr(reverse_ip, "_fetch_domains", fetch)
    failed = discovery.reverse_ip_lookup("8.8.8.8")
    first = discovery.reverse_ip_lookup("8.8.8.8")
    second = discovery.reverse_ip_lookup("8.8.8.8")
    assert failed["status"] == "rate_limited" and failed["cached"] is False
    assert first["status"] == second["status"] == "ok"
    assert not first["cached"] and second["cached"]
    assert first["checked_at"] == second["checked_at"]
    assert first["data"]["domains"] == second["data"]["domains"]
    assert fetch.call_count == 2


def test_rdap_bootstrap_refreshes_once_day_has_elapsed(monkeypatch):
    clock = [0.0]
    monkeypatch.setattr(ttl_cache, "monotonic", lambda: clock[0])
    monkeypatch.setattr(
        domain_info,
        "RDAP_SERVICES_CACHE",
        TTLCache(ttl=86400, max_entries=1, cacheable=bool, mark_cached=False),
    )
    fetch = Mock(
        side_effect=[
            ValueError("registry unavailable"),
            [[["com"], ["https://first.example.com"]]],
            [[["com"], ["https://second.example.com"]]],
        ]
    )
    monkeypatch.setattr(domain_info, "_fetch_rdap_services", fetch)
    with pytest.raises(ValueError):
        domain_info.get_rdap_services()
    assert domain_info.get_rdap_server("example.com") == "https://first.example.com"
    clock[0] = 86399
    assert domain_info.get_rdap_server("example.com") == "https://first.example.com"
    clock[0] = 86400
    assert domain_info.get_rdap_server("example.com") == "https://second.example.com"
    assert fetch.call_count == 3


def test_server_side_cache_is_shared_but_keys_isolate_modules_and_targets(monkeypatch):
    assert all(
        module.CACHE is server_cache.CACHE
        for module in (
            cors_analysis,
            public_documents,
            security_headers,
            tls_capabilities,
        )
    )
    c = TTLCache(ttl=1200, max_entries=256, cacheable=lambda r: r["status"] == "ok")
    lookups = [
        (
            security_headers,
            "_fetch_security_headers",
            lambda: security_headers.get_security_headers("example.com", path="/a"),
        ),
        (
            cors_analysis,
            "_run_cors_analysis",
            lambda: cors_analysis.get_cors_analysis("example.com", path="/a"),
        ),
        (
            public_documents,
            "_fetch_public_documents",
            lambda: public_documents.get_public_documents("example.com"),
        ),
        (
            tls_capabilities,
            "_fetch_tls_capabilities",
            lambda: tls_capabilities.get_tls_capabilities("example.com"),
        ),
    ]
    for i, (module, fetch_name, _) in enumerate(lookups):
        monkeypatch.setattr(module, "CACHE", c)
        monkeypatch.setattr(module, fetch_name, Mock(return_value=report(i)))
    for i, (_, _, lookup) in enumerate(lookups):
        assert lookup()["value"] == [i]
        assert lookup()["cached"] is True
    assert not security_headers.get_security_headers("example.com", path="/b")["cached"]
    assert not cors_analysis.get_cors_analysis("example.com", path="/a", scheme="http")[
        "cached"
    ]
