"""Passive, target-scoped Certificate Transparency observations from crt.sh."""

from datetime import datetime, timezone

from schemas.api import APIStatus as S
from services.common.api_result import response
from services.common.domains import DOMAIN_PATTERN
from services.common.investigation_scope import is_in_scope
from services.common.ttl_cache import TTLCache
from services.domain.history_client import HistoryProviderError, fetch_history_json

SOURCE = "crt.sh"
URL = "https://crt.sh/"
MAX_BYTES = 8 * 1024 * 1024
MAX_CERTIFICATES = 200
CACHE = TTLCache(
    ttl=3600,
    max_entries=128,
    cacheable=lambda result: (
        result["status"] in {"ok", "no_data"}
        or (result["status"] == "partial" and result["data"]["queries_completed"] == 2)
    ),
)


def scoped_name(value, domain):
    if not isinstance(value, str):
        return None
    name = value.strip().lower().rstrip(".")
    bare = name[2:] if name.startswith("*.") else name
    if DOMAIN_PATTERN.fullmatch(bare) and is_in_scope(bare, domain):
        return name
    return None


def timestamp(value):
    if not isinstance(value, str) or not value or len(value) > 64:
        return None
    try:
        date = datetime.fromisoformat(value.replace("Z", "+00:00"))
        if date.tzinfo is None:
            # crt.sh JSON timestamps omit the UTC offset.
            date = date.replace(tzinfo=timezone.utc)
        return date.astimezone(timezone.utc).isoformat()
    except (ValueError, OverflowError):
        return None


def bounded_text(value, limit):
    if not isinstance(value, str) or not value.strip():
        return None
    return value.strip()[:limit]


def parse_certificate_rows(rows, domain):
    """Deduplicate crt.sh IDs; merge known names from both query results."""
    by_id = {}
    malformed = 0
    for row in rows:
        if not isinstance(row, dict):
            malformed += 1
            continue
        raw_id = row.get("id")
        if not isinstance(raw_id, (int, str)) or isinstance(raw_id, bool):
            malformed += 1
            continue
        if isinstance(raw_id, str) and (
            not raw_id.isascii() or not raw_id.isdecimal() or len(raw_id) > 18
        ):
            malformed += 1
            continue
        identifier = int(raw_id)
        if not 0 < identifier < 10**18:
            malformed += 1
            continue
        common_name = scoped_name(row.get("common_name"), domain)
        name_value = row.get("name_value")
        if not isinstance(name_value, str):
            malformed += 1
            name_value = ""
        names = {
            name
            for line in name_value.splitlines()
            if (name := scoped_name(line, domain))
        }
        if common_name:
            names.add(common_name)
        if not names:
            # Certificate search matches are not a license to include outside names.
            continue
        logged_at = timestamp(row.get("entry_timestamp"))
        not_before = timestamp(row.get("not_before"))
        not_after = timestamp(row.get("not_after"))
        if not (logged_at and not_before and not_after) or not_before > not_after:
            malformed += 1
            if not_before and not_after and not_before > not_after:
                not_before = not_after = None
        existing = by_id.get(identifier)
        if existing:
            existing["names"] = sorted(set(existing["names"]) | names)
            if logged_at and (
                not existing["logged_at"] or logged_at < existing["logged_at"]
            ):
                existing["logged_at"] = logged_at
            continue
        by_id[identifier] = {
            "id": str(identifier),  # JSON-safe even for large provider identifiers.
            "common_name": common_name,
            "issuer": bounded_text(row.get("issuer_name"), 500),
            "serial_number": bounded_text(row.get("serial_number"), 128),
            "names": sorted(names),
            "logged_at": logged_at,
            "not_before": not_before,
            "not_after": not_after,
        }

    entries = sorted(
        by_id.values(),
        key=lambda row: (
            row["not_before"] or "",
            row["logged_at"] or "",
            int(row["id"]),
        ),
        reverse=True,
    )
    return entries, malformed


def empty_data(domain):
    return {
        "domain": domain,
        "certificates": [],
        "total_observed": 0,
        "unique_names": 0,
        "unique_issuers": 0,
        "truncated": False,
        "queries_completed": 0,
        "queries_expected": 2,
    }


def fetch_certificate_history(domain):
    data = empty_data(domain)
    rows = []
    failures = []
    warnings = []
    # Exact hostname and descendant entries; both must succeed for full query coverage.
    for query, label in ((domain, "Exact hostname"), ("%." + domain, "Descendants")):
        try:
            result = fetch_history_json(
                URL, SOURCE, params={"q": query, "output": "json"}, max_bytes=MAX_BYTES
            )
            if not isinstance(result, list):
                raise HistoryProviderError(S.ERROR, "Unexpected crt.sh response.")
            data["queries_completed"] += 1
            rows.extend(result)
        except HistoryProviderError as error:
            failures.append(error)
            warnings.append(f"{label}: {error}")
            # Do not immediately repeat a request after a quota or access denial.
            if error.status in {S.RATE_LIMITED, S.BLOCKED}:
                break

    entries, malformed = parse_certificate_rows(rows, domain)
    data.update(
        {
            "certificates": entries[:MAX_CERTIFICATES],
            "total_observed": len(entries),
            "unique_names": len({name for row in entries for name in row["names"]}),
            "unique_issuers": len({row["issuer"] for row in entries if row["issuer"]}),
            "truncated": len(entries) > MAX_CERTIFICATES,
        }
    )
    if not data["queries_completed"]:
        error = failures[0]
        return response(
            domain,
            SOURCE,
            data,
            error.status,
            warnings=warnings,
            message=str(error),
            cached=False,
        )
    if malformed:
        warnings.append(f"{malformed} provider entries were incomplete or malformed.")
    if data["truncated"]:
        warnings.append(
            f"Showing the newest {MAX_CERTIFICATES} certificate entries from this response."
        )
    if failures or malformed or data["truncated"]:
        status = S.PARTIAL
    else:
        status = S.OK if entries else S.NO_DATA
    return response(domain, SOURCE, data, status, warnings=warnings, cached=False)


def get_certificate_history(domain, refresh=False):
    return CACHE.get_or_fetch(
        domain, lambda: fetch_certificate_history(domain), refresh=refresh
    )
