"""Bounded detection of address wildcard-like DNS behavior."""

import ipaddress
import secrets
from services.common.cancellation import AnalysisExecutor
from datetime import datetime, timezone
from threading import BoundedSemaphore
from time import monotonic

import dns.exception
import dns.resolver

from services.common.domains import DOMAIN_PATTERN
from services.common.ttl_cache import TTLCache
from services.dns.resolver import create_named_resolver


RESOLVERS = (("cloudflare", "Cloudflare"), ("google", "Google"))
SAMPLE_COUNT = 3
BUDGET = 8
CACHE_TTL = 300
WORKERS = BoundedSemaphore(2)

CACHE = TTLCache(
    ttl=CACHE_TTL,
    max_entries=256,
    cacheable=lambda report: report["status"] in {"observed", "not_observed"},
)


def sample_names(scope):
    # Keep labels unpredictable and the full DNS name within 253 characters.
    return tuple(
        f"sitecheck-{secrets.token_hex(8)}.{scope}"
        for _ in range(SAMPLE_COUNT)
    )


def query_addresses(resolver, hostname, record_type, deadline):
    remaining = deadline - monotonic()
    if remaining <= 0:
        return "incomplete", [], "Lookup budget exceeded"
    try:
        answers = resolver.resolve(
            hostname + ".", record_type,
            search=False, lifetime=min(2.0, remaining),
        )
        version = 4 if record_type == "A" else 6
        addresses = {ipaddress.ip_address(answer.to_text()) for answer in answers}
        if any(address.version != version for address in addresses):
            return "incomplete", [], "Unexpected address family"
        return (
            "resolved" if addresses else "no_address",
            sorted(str(address) for address in addresses),
            None,
        )
    except dns.resolver.NXDOMAIN:
        return "nxdomain", [], None
    except dns.resolver.NoAnswer:
        return "no_address", [], None
    except dns.exception.Timeout:
        return "incomplete", [], "Timeout"
    except (dns.exception.DNSException, ValueError):
        return "incomplete", [], "DNS lookup failed"


def inspect_sample(resolver, hostname, deadline):
    a_status, ipv4, a_error = query_addresses(resolver, hostname, "A", deadline)
    aaaa_status, ipv6, aaaa_error = query_addresses(
        resolver, hostname, "AAAA", deadline
    )
    statuses = {a_status, aaaa_status}
    if "incomplete" in statuses:
        status = "incomplete"
    elif statuses == {"nxdomain"}:
        status = "nxdomain"
    elif "nxdomain" in statuses:
        status = "incomplete"  # Contradictory name existence.
    elif "resolved" in statuses:
        status = "resolved"
    else:
        status = "no_address"

    return {
        "hostname": hostname,
        "status": status,
        "ipv4": ipv4,
        "ipv6": ipv6,
        "errors": {
            record: error
            for record, error in (("A", a_error), ("AAAA", aaaa_error))
            if error
        },
    }


def inspect_resolver(key, label, names):
    resolver = create_named_resolver(key, timeout=1.5, lifetime=2)
    deadline = monotonic() + BUDGET
    return {
        "resolver": label,
        "samples": [
            inspect_sample(resolver, name, deadline) for name in names
        ],
    }


def new_report(scope):
    return {
        "scope": scope,
        "status": "inconclusive",
        "signature": None,
        "resolvers": [],
        "checked_at": datetime.now(timezone.utc).isoformat(),
        "cache_ttl": CACHE_TTL,
        "note": None,
    }


def assess_reports(scope, results):
    report = new_report(scope)
    report["resolvers"] = results
    if len(results) != len(RESOLVERS) or any(
        len(item["samples"]) != SAMPLE_COUNT for item in results
    ):
        report["note"] = "Incomplete DNS sampling."
        return report

    samples = [sample for item in results for sample in item["samples"]]
    statuses = {sample["status"] for sample in samples}

    if statuses == {"resolved"}:
        report["status"] = "observed"
        first = samples[0]
        if all(
            sample["ipv4"] == first["ipv4"]
            and sample["ipv6"] == first["ipv6"]
            for sample in samples
        ):
            report["signature"] = {
                "ipv4": first["ipv4"],
                "ipv6": first["ipv6"],
            }
            report["note"] = (
                "All synthetic names resolved to the same address sets. "
                "Matching verified direct subdomains are marked for review; "
                "a match does not prove that a hostname is a wildcard."
            )
        else:
            report["note"] = (
                "All synthetic names resolved, but address sets vary. "
                "No reliable exact-match signature is available."
            )
    elif statuses <= {"nxdomain", "no_address"}:
        report["status"] = "not_observed"
        report["note"] = (
            "No A/AAAA wildcard-like answers were observed in the sample. "
            "Other record types or nested DNS scopes may behave differently."
        )
    else:
        report["note"] = (
            "DNS responses are mixed or incomplete. "
            "No wildcard match classification was made."
        )
    return report


def run_lookup(scope):
    if not WORKERS.acquire(blocking=False):
        report = new_report(scope)
        report["note"] = "DNS audit is busy. Try again later."
        return report
    try:
        names = sample_names(scope)
        with AnalysisExecutor(max_workers=len(RESOLVERS)) as executor:
            futures = [
                executor.submit(inspect_resolver, key, label, names)
                for key, label in RESOLVERS
            ]
            results = [future.result() for future in futures]
        return assess_reports(scope, results)
    finally:
        WORKERS.release()


def get_wildcard_dns(domain):
    scope = domain.strip().lower().rstrip(".")
    if not DOMAIN_PATTERN.fullmatch(scope):
        raise ValueError("Invalid domain name")
    if len(scope) + len("sitecheck-") + 16 + 1 > 253:
        report = new_report(scope)
        report["note"] = "Hostname is too long for synthetic DNS labels."
        return report

    return CACHE.get_or_fetch(scope, lambda: run_lookup(scope))
