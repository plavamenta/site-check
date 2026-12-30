"""Bounded, read-only DNS audit of one selected hostname."""

from datetime import datetime, timezone
from threading import BoundedSemaphore
from time import monotonic

import dns.exception
import dns.resolver

from services.common.cancellation import AnalysisExecutor
from services.common.domains import DOMAIN_PATTERN
from services.common.ttl_cache import TTLCache
from services.dns.resolver import create_named_resolver

RESOLVERS = (("cloudflare", "Cloudflare"), ("google", "Google"))
MAX_HOPS = 5
DNS_BUDGET = 4.0
WORKERS = BoundedSemaphore(2)
CACHE_TTL = 5 * 60
CACHE = TTLCache(
    ttl=CACHE_TTL,
    max_entries=128,
    cacheable=lambda report: report["status"] != "inconclusive",
)


def dns_name(value):
    return str(value).lower().rstrip(".")


def valid_hostname(value):
    return isinstance(value, str) and DOMAIN_PATTERN.fullmatch(value) is not None


def check_scope(domain, hostname):
    if not valid_hostname(domain) or not valid_hostname(hostname):
        raise ValueError("Invalid domain or hostname")
    if hostname != domain and not hostname.endswith("." + domain):
        raise ValueError("Hostname must belong to the selected domain")


def inspect_resolver(hostname, resolver_key, resolver_label):
    """Follow only DNS-observed aliases, never HTTP or resource access."""
    result = {
        "resolver": resolver_label,
        "status": "incomplete",
        "chain": [],
        "terminal": hostname,
        "error": None,
    }

    def incomplete(message):
        result["error"] = message
        return result

    deadline = monotonic() + DNS_BUDGET
    current = hostname
    visited = set()

    try:
        resolver = create_named_resolver(
            resolver_key,
            timeout=1.5,
            lifetime=DNS_BUDGET,
        )

        for hop in range(MAX_HOPS + 1):
            result["terminal"] = current
            if current in visited:
                return incomplete("CNAME loop detected")
            visited.add(current)

            remaining = deadline - monotonic()
            if remaining <= 0:
                return incomplete("DNS lookup timed out")

            try:
                answer = resolver.resolve(
                    current + ".",
                    "CNAME",
                    search=False,
                    lifetime=remaining,
                    raise_on_no_answer=False,
                )
            except dns.resolver.NXDOMAIN as error:
                # NXDOMAIN may refer to an unseen canonical target rather
                # than the queried name. Do not infer a dangling record then.
                try:
                    canonical = dns_name(error.canonical_name)
                except (TypeError, AttributeError, KeyError):
                    return incomplete("Could not establish which DNS name is absent")
                if canonical != current:
                    return incomplete("NXDOMAIN refers to an unobserved alias")
                result["status"] = "nxdomain"
                return result

            if dns_name(answer.canonical_name) != current:
                return incomplete("Unexpected DNS alias in the answer")

            if answer.rrset is None:
                # NOERROR/NODATA for CNAME: the name exists in DNS, but
                # may not have an A/AAAA record or a working web service.
                result["status"] = "exists"
                return result

            if dns_name(answer.rrset.name) != current:
                return incomplete("CNAME owner does not match the queried hostname")

            records = list(answer.rrset)
            if len(records) != 1:
                return incomplete("Ambiguous CNAME response")
            if hop == MAX_HOPS:
                return incomplete("CNAME chain limit reached")

            target = dns_name(records[0].target)
            if not valid_hostname(target):
                return incomplete("Unsupported CNAME target name")

            result["chain"].append({"hostname": current, "target": target})
            current = target

    except dns.exception.Timeout:
        return incomplete("DNS lookup timed out")
    except (dns.exception.DNSException, OSError):
        return incomplete("DNS lookup failed")

    return incomplete("CNAME chain limit reached")


def new_report(domain, hostname):
    return {
        "domain": domain,
        "hostname": hostname,
        "status": "inconclusive",
        "severity": "unknown",
        "source": "DNS CNAME",
        "checked_at": datetime.now(timezone.utc).isoformat(),
        "cname_chain": [],
        "terminal": None,
        "resolvers": [],
        "note": None,
    }


def assess_reports(domain, hostname, results):
    report = new_report(domain, hostname)
    report["resolvers"] = results

    if len(results) != len(RESOLVERS) or any(
        item["status"] not in {"exists", "nxdomain"} for item in results
    ):
        report["note"] = (
            "DNS evidence is incomplete. No takeover conclusion can be drawn."
        )
        return report

    first = results[0]
    if any(
        item["status"] != first["status"]
        or item["chain"] != first["chain"]
        or item["terminal"] != first["terminal"]
        for item in results[1:]
    ):
        report["note"] = "DNS resolvers disagree. Review their individual observations."
        return report

    report["cname_chain"] = first["chain"]
    report["terminal"] = first["terminal"]

    if first["status"] == "nxdomain" and first["chain"]:
        report["status"] = "potential_dangling"
        report["severity"] = "review"
        report["note"] = (
            "Both DNS resolvers report that the CNAME chain ends at "
            "a nonexistent DNS name. Review the DNS record and resource "
            "ownership. This does not establish that the name is claimable."
        )
    elif first["status"] == "nxdomain":
        report["status"] = "hostname_not_found"
        report["severity"] = "info"
        report["note"] = "The hostname does not exist in either DNS response."
    elif first["chain"]:
        report["status"] = "target_exists"
        report["severity"] = "info"
        report["note"] = (
            "The terminal name exists in both DNS responses. "
            "Resource availability and ownership were not tested."
        )
    else:
        report["status"] = "no_cname"
        report["severity"] = "info"
        report["note"] = (
            "No CNAME was observed. Other takeover conditions are outside this check."
        )

    return report


def run_lookup(domain, hostname):
    if not WORKERS.acquire(blocking=False):
        report = new_report(domain, hostname)
        report["note"] = "DNS audit is busy. Try again later."
        return report

    try:
        with AnalysisExecutor(max_workers=len(RESOLVERS)) as executor:
            futures = [
                executor.submit(inspect_resolver, hostname, key, label)
                for key, label in RESOLVERS
            ]
            results = [future.result() for future in futures]
        return assess_reports(domain, hostname, results)
    finally:
        WORKERS.release()


def get_dangling_dns(domain, hostname):
    check_scope(domain, hostname)
    return CACHE.get_or_fetch((domain, hostname), lambda: run_lookup(domain, hostname))
