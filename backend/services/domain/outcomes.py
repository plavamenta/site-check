"""Translate domain observations into API outcomes."""

from schemas.api import APIStatus as S
from services.common.outcomes import failure_status
from services.dns.outcomes import dns_comparison_outcome


def domain_outcome(report):
    dns_status, warnings = dns_comparison_outcome(report.get("dns_comparison", {}))
    errors = report.get("dns_errors", {})
    records = report.get("dns_records", {})
    failed_records = [kind for kind, value in errors.items() if value != "NXDOMAIN"]
    warnings += [f"DNS {kind}: lookup incomplete." for kind in failed_records]
    registration = report.get("registration") or {}
    if registration.get("error"):
        warnings.append("Registration lookup incomplete.")
    endpoints = report.get("endpoints", [])
    for item in endpoints:
        if item.get("ssl", {}).get("status") in {
            "Unavailable",
            "Blocked",
            "Not checked",
        }:
            warnings.append(f"TLS not fully checked for {item['ip']}.")
        if (item.get("hosting") or {}).get("error"):
            warnings.append(f"Hosting lookup incomplete for {item['ip']}.")
    useful = (
        dns_status != S.UNAVAILABLE
        or any(kind not in failed_records for kind in records)
        or (registration and not registration.get("error"))
    )
    if not useful:
        return S.UNAVAILABLE, warnings
    if warnings or dns_status in {S.PARTIAL, S.UNAVAILABLE} or report.get("truncated"):
        return S.PARTIAL, warnings
    # A registered domain with no address is still valid domain intelligence.
    return S.OK, warnings


def privacy_outcome(report):
    error = report.get("error")
    if error:
        return failure_status(report), []
    return (
        S.OK
        if any(
            report.get(k) is not None
            for k in (
                "is_anonymous",
                "vpn",
                "proxy",
                "tor",
                "hosting",
                "risk",
                "service",
            )
        )
        else S.NO_DATA
    ), []
