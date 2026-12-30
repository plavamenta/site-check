"""Translate discovery observations into API outcomes."""

from schemas.api import APIStatus as S
from services.common.outcomes import failure_status


def subdomains_outcome(report):
    error = report.get("error")
    if error:
        return failure_status(report), []
    if report.get("truncated"):
        return S.PARTIAL, ["Subdomain result limit reached."]
    return (S.OK if report.get("total_found") else S.NO_DATA), []


def reverse_ip_outcome(report):
    error = report.get("error")
    if error:
        return failure_status(report), []
    warnings = []
    if report.get("potentially_truncated"):
        warnings.append(
            "More provider records may be available."
            if report.get("next_cursor")
            else "Provider pagination could not continue."
        )
    if report.get("skipped_records"):
        warnings.append("Some resolution records were malformed or incomplete.")
    if warnings:
        return S.PARTIAL, warnings
    return (S.OK if report.get("domains") else S.NO_DATA), []


def dangling_outcome(report):
    status = report.get("status")
    if status == "inconclusive":
        resolvers = report.get("resolvers", [])
        useful = any(row.get("status") in {"exists", "nxdomain"} for row in resolvers)
        return (S.PARTIAL if useful else S.UNAVAILABLE), [report.get("note")]
    return S.OK, []


def wildcard_outcome(report):
    status = report.get("status")
    if status == "inconclusive":
        resolvers = report.get("resolvers", [])
        useful = any(
            sample.get("status") in {"resolved", "nxdomain", "no_address"}
            for row in resolvers
            for sample in row.get("samples", [])
        )
        return (S.PARTIAL if useful else S.UNAVAILABLE), [report.get("note")]
    return S.OK, []


def cloud_outcome(report):
    status = report.get("status")
    error = report.get("error")
    if report.get("truncated"):
        return S.PARTIAL, [report.get("note") or "Result limit reached."]
    if status == "found":
        return S.OK, []
    if status in {"no_reference", "not_found"}:
        return S.NO_DATA, []
    if report.get("cname_chain") or report.get("references"):
        return S.PARTIAL, [error or report.get("note")]
    return (failure_status(report, S.UNAVAILABLE) if error else S.UNAVAILABLE), [
        report.get("note")
    ]


def content_outcome(report):
    return cloud_outcome(report)
