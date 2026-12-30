"""Regression coverage for large passive discovery snapshots (no live scans)."""

import json
from types import SimpleNamespace
from unittest.mock import Mock
from urllib.parse import urlencode

import pytest
from test_api_contract import request

from services.common import ttl_cache
from services.common.ttl_cache import TTLCache
from services.discovery import subdomains

SCOPE = "example.com"


def build_snapshot(count=13_600, snapshot_id="a" * 32):
    # Simulate the original issue without using target-specific hostnames.
    items = [
        {"host": f"host-{i:05}.dynamic.{SCOPE}", "sources": ["chaos"]}
        for i in range(count - 2)
    ] + [
        {"host": f"www.{SCOPE}", "sources": ["crtsh", "chaos"]},
        {"host": f"app-dev.{SCOPE}", "sources": ["virustotal"]},
        {"host": f"www.{SCOPE}", "sources": ["shodanct"]},
        {"host": "outside.invalid", "sources": ["chaos"]},
    ]
    return {
        **subdomains.parse_subfinder_output("\n".join(map(json.dumps, items)), SCOPE),
        "snapshot_id": snapshot_id,
        "checked_at": "2026-01-01T00:00:00Z",
    }


@pytest.fixture
def client(monkeypatch):
    monkeypatch.setattr(
        subdomains, "CACHE", TTLCache(ttl=3600, max_entries=8, cacheable=lambda _: True)
    )
    fetch = Mock(return_value=build_snapshot())
    monkeypatch.setattr(subdomains, "run_subfinder", fetch)

    def get(path, params=None):
        status, payload = request(path + ("?" + urlencode(params) if params else ""))
        return SimpleNamespace(
            status_code=status, text=json.dumps(payload), json=lambda: payload
        )

    return SimpleNamespace(get=get), fetch


def get_page(http, **params):
    result = http.get(f"/api/subdomains/{SCOPE}", params=params)
    assert result.status_code == 200, result.text
    return result.json()


def test_large_snapshot_preserves_all_names_and_orders_dynamic_last(client):
    http, fetch = client
    first = get_page(http)
    data = first["data"]
    assert first["status"] == "ok" and not first["cached"]
    assert (
        data["total_found"]
        == data["retained_count"]
        == data["total_matching"]
        == 13_600
    )
    assert data["dynamic_count"] == 13_598
    assert data["subdomains"][:2] == [f"app-dev.{SCOPE}", f"www.{SCOPE}"]
    assert data["details"][f"www.{SCOPE}"] == ["chaos", "crtsh", "shodanct"]
    assert len(data["subdomains"]) == len(data["details"]) == 15
    assert not data["truncated"]
    assert data["source_counts"] == {
        "chaos": 13_599,
        "crtsh": 1,
        "shodanct": 1,
        "virustotal": 1,
    }

    last = get_page(http, snapshot_id=data["snapshot_id"], page=99999)["data"]
    assert last["page"] == last["total_pages"] == 907
    assert len(last["subdomains"]) == 10
    assert last["subdomains"][-1] == f"host-13597.dynamic.{SCOPE}"
    fetch.assert_called_once_with(SCOPE)


def test_filters_apply_before_pagination_and_stats_remain_global(client):
    http, fetch = client
    data = get_page(http)["data"]
    args = {"snapshot_id": data["snapshot_id"]}
    hidden = get_page(http, **args, hide_dynamic=True)["data"]
    assert hidden["total_matching"] == 2 and hidden["dynamic_count"] == 13_598
    assert hidden["subdomains"] == [f"app-dev.{SCOPE}", f"www.{SCOPE}"]
    assert get_page(http, **args, provider="CRTSh")["data"]["subdomains"] == [
        f"www.{SCOPE}"
    ]
    assert get_page(http, **args, search="13597")["data"]["subdomains"] == [
        f"host-13597.dynamic.{SCOPE}"
    ]
    assert get_page(http, **args, interesting=True)["data"]["subdomains"] == [
        f"app-dev.{SCOPE}"
    ]
    empty = get_page(http, **args, search="missing-name")
    assert empty["status"] == "ok" and empty["data"]["total_matching"] == 0
    assert empty["data"]["subdomains"] == []
    fetch.assert_called_once()


def test_refresh_invalidates_old_snapshot_and_does_not_rescan_during_page_lookup(
    client,
):
    http, fetch = client
    first = get_page(http)["data"]
    fetch.return_value = build_snapshot(10, snapshot_id="b" * 32)
    refreshed = get_page(http, refresh=True)
    assert refreshed["data"]["snapshot_id"] == "b" * 32 and not refreshed["cached"]
    expired = http.get(
        f"/api/subdomains/{SCOPE}", params={"snapshot_id": first["snapshot_id"]}
    )
    assert expired.status_code == 409 and expired.json()["status"] == "error"
    assert fetch.call_count == 2


def test_missing_or_expired_snapshot_does_not_trigger_scan(client, monkeypatch):
    http, fetch = client
    clock = [0.0]
    monkeypatch.setattr(ttl_cache, "monotonic", lambda: clock[0])
    missing = http.get(f"/api/subdomains/{SCOPE}", params={"snapshot_id": "c" * 32})
    assert missing.status_code == 409
    fetch.assert_not_called()
    first = get_page(http)["data"]
    clock[0] = 3600
    expired = http.get(
        f"/api/subdomains/{SCOPE}", params={"snapshot_id": first["snapshot_id"]}
    )
    assert expired.status_code == 409
    fetch.assert_called_once()


def test_snapshot_cannot_be_used_for_another_scope(client):
    http, fetch = client
    first = get_page(http)["data"]
    invalid = http.get(
        "/api/subdomains/shop.example.com", params={"snapshot_id": first["snapshot_id"]}
    )
    assert invalid.status_code == 409
    fetch.assert_called_once_with(SCOPE)


@pytest.mark.parametrize(
    "params",
    [
        {"page": 0},
        {"page_size": 251},
        {"snapshot_id": "invalid"},
        {"search": "x" * 254},
        {"provider": "x" * 65},
    ],
)
def test_page_parameters_are_bounded(client, params):
    http, fetch = client
    assert http.get(f"/api/subdomains/{SCOPE}", params=params).status_code == 422
    fetch.assert_not_called()


def test_retention_cap_reports_partial_and_prioritizes_non_dynamic(monkeypatch, client):
    http, fetch = client
    monkeypatch.setattr(subdomains, "MAX_SUBDOMAINS", 5)
    fetch.return_value = build_snapshot(20)
    result = get_page(http)
    assert result["status"] == "partial"
    assert result["data"]["total_found"] == 20 and result["data"]["retained_count"] == 5
    assert result["data"]["subdomains"][:2] == [f"app-dev.{SCOPE}", f"www.{SCOPE}"]
    assert result["data"]["truncated"]


def test_snapshot_without_provider_results_is_no_data(client):
    http, fetch = client
    fetch.return_value = {
        **subdomains.parse_subfinder_output("", SCOPE),
        "snapshot_id": "a" * 32,
        "checked_at": "2026-01-01T00:00:00Z",
    }
    result = get_page(http)
    assert result["status"] == "no_data" and result["data"]["total_matching"] == 0


def test_interesting_hostname_roles_include_numbered_labels():
    for hostname in ("mail02", "vpn1", "api", "admin", "staging", "development"):
        assert subdomains.is_interesting_hostname(f"{hostname}.{SCOPE}", SCOPE)
    assert not subdomains.is_interesting_hostname(f"rapid.{SCOPE}", SCOPE)
