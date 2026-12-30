"""Known npm package/version hints against OSV. No target URLs leave the backend."""

import json
import re
from datetime import datetime, timezone

import requests

from services.client_side.dependency_inventory import library_hint
from services.common import provider_http
from services.common.deadline import remaining, within_deadline
from services.common.ttl_cache import TTLCache

SOURCE = "OSV"
PACKAGES = {
    "jQuery": "jquery",
    "jQuery UI": "jquery-ui",
    "Bootstrap": "bootstrap",
    "React": "react",
    "React DOM": "react-dom",
    "Vue": "vue",
    "AngularJS": "angular",
    "Lodash": "lodash",
    "Moment.js": "moment",
    "Axios": "axios",
    "Chart.js": "chart.js",
    "D3": "d3",
    "Underscore": "underscore",
}
EXACT_VERSION = re.compile(r"\d{1,8}\.\d{1,8}\.\d{1,8}(?:-[A-Za-z0-9.-]{1,40})?")
ADVISORY_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}")
MAX_QUERIES = 20
MAX_IDS = 50
MAX_RESPONSE = 512 * 1024
CACHE = TTLCache(ttl=600, max_entries=128, cacheable=lambda r: r.get("status") == "ok")


def dependency_hint(parsed):
    hint = library_hint(parsed)
    if not hint:
        return None
    name, version = hint
    return {
        "name": name,
        "package": PACKAGES[name],
        "version": version,
        "eligible": bool(version and EXACT_VERSION.fullmatch(version)),
        "basis": "URL hint",
    }


@within_deadline(24)
def _query(pairs):
    base = {
        "source": SOURCE,
        "checked_at": datetime.now(timezone.utc).isoformat(),
        "results": [],
        "reason": None,
    }
    queries = [
        {"package": {"ecosystem": "npm", "name": name}, "version": version}
        for name, version in pairs
    ]
    try:
        with provider_http.post(
            "https://api.osv.dev/v1/querybatch",
            json={"queries": queries},
            headers={"Accept": "application/json"},
            timeout=12,
            allow_redirects=False,
            stream=True,
        ) as response:
            if response.status_code != 200:
                return {
                    **base,
                    "status": "rate_limited"
                    if response.status_code == 429
                    else "unavailable",
                    "reason": f"OSV returned HTTP {response.status_code}",
                }
            data = bytearray()
            for chunk in response.iter_content(chunk_size=16384):
                remaining()
                data.extend(chunk)
                if len(data) > MAX_RESPONSE:
                    return {
                        **base,
                        "status": "partial",
                        "reason": "OSV response size limit reached",
                    }
            remaining()
            results = json.loads(data).get("results")
        if not isinstance(results, list) or len(results) != len(pairs):
            raise ValueError("Unexpected response")
        incomplete = False
        for (name, version), result in zip(pairs, results):
            if not isinstance(result, dict):
                raise ValueError("Unexpected response")
            vulns = result.get("vulns", [])
            if not isinstance(vulns, list):
                raise ValueError("Unexpected response")
            ids = sorted(
                {
                    v["id"]
                    for v in vulns[:MAX_IDS]
                    if isinstance(v, dict)
                    and isinstance(v.get("id"), str)
                    and ADVISORY_ID.fullmatch(v["id"])
                }
            )
            partial = bool(
                result.get("next_page_token")
                or len(vulns) > MAX_IDS
                or len(ids) != len(vulns)
            )
            incomplete |= partial
            base["results"].append(
                {
                    "package": name,
                    "version": version,
                    "advisory_ids": ids,
                    "status": "partial"
                    if partial
                    else "matches"
                    if ids
                    else "no_matches",
                }
            )
        return {
            **base,
            "status": "partial" if incomplete else "ok",
            "reason": "Some OSV records were incomplete or capped"
            if incomplete
            else None,
        }
    except (requests.RequestException, ValueError, TypeError, AttributeError, OSError):
        return {**base, "status": "unavailable", "reason": "OSV lookup failed"}


def lookup(hints, refresh=False):
    pairs = sorted(
        {
            (item["package"], item["version"])
            for item in hints
            if item.get("package") in PACKAGES.values()
            and isinstance(item.get("version"), str)
            and EXACT_VERSION.fullmatch(item["version"])
        }
    )
    if not pairs:
        return {
            "source": SOURCE,
            "status": "no_data",
            "results": [],
            "reason": "No recognized exact npm package/version hints",
        }
    selected = tuple(pairs[:MAX_QUERIES])
    result = CACHE.get_or_fetch(selected, lambda: _query(selected), refresh=refresh)
    return {
        **result,
        "omitted": len(pairs) - len(selected),
        "status": "partial"
        if len(pairs) > len(selected) and result["status"] == "ok"
        else result["status"],
    }
