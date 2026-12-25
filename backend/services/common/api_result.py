"""Explicit outcome translation at the API boundary, not inside findings."""
from datetime import datetime, timezone

from schemas.api import APIStatus as S

TERMINAL = {S.UNAVAILABLE, S.BLOCKED, S.RATE_LIMITED, S.ERROR}
DEFAULT_ERRORS = {
    S.UNAVAILABLE: "The lookup could not be completed.",
    S.BLOCKED: "The requested lookup was blocked.",
    S.RATE_LIMITED: "The provider rate limit was reached. Try again later.",
    S.ERROR: "The lookup failed.",
}


def utc_now():
    return datetime.now(timezone.utc).isoformat()


def response(target, source, data, status=S.OK, *, warnings=(),
             message=None, code=None, cached=None, checked_at=None):
    status = S(status)
    warnings = list(dict.fromkeys(w for w in warnings if w))
    if status == S.PARTIAL and not warnings:
        warnings = ["Some checks could not be completed. Review the available evidence."]
    return {
        "status": status.value,
        "target": target,
        "source": source,
        "checked_at": checked_at or data.get("checked_at") or data.get("queried_at") or utc_now(),
        "cached": cached if cached is not None else data.get("cached"),
        "data": data,
        "warnings": warnings,
        "error": {"code": code or status.value.upper(),
                  "message": message or DEFAULT_ERRORS[status]} if status in TERMINAL else None,
    }


def legacy_failure(message):
    """Translate known service failure reasons; no guessing from findings."""
    text = (message or "").lower()
    if any(term in text for term in ("rate limit", "quota", "http 429")):
        return S.RATE_LIMITED
    if any(term in text for term in ("access denied", "access forbidden", "non-public",
                                     "blocked", "robots.txt disallows", "http 403", "http 401", "invalid virustotal api key",
                                     "invalid ipinfo token")):
        return S.BLOCKED
    if any(term in text for term in ("not configured", "not installed", "timed out",
                                     "connection", "connect", "busy", "unavailable",
                                     "http 5", "unable to execute", "lookup failed")):
        return S.UNAVAILABLE
    return S.ERROR


def dns_comparison_outcome(report):
    """NXDOMAIN is a DNS answer; transport failure is not. Count A/AAAA separately."""
    observed = failures = public_observed = 0
    warnings = []
    addresses = bool(report.get("unique_ipv4") or report.get("unique_ipv6"))
    for row in report.get("resolvers", []):
        errors = row.get("errors", {})
        if row.get("server") == "System resolver":
            # getaddrinfo cannot reliably distinguish NXDOMAIN from NODATA.
            if errors and errors.get("system") != "No address":
                failures += 1
            else:
                observed += 1
        else:
            for kind in ("A", "AAAA"):
                if kind in errors and errors[kind] != "NXDOMAIN":
                    failures += 1
                else:
                    observed += 1
                    public_observed += 1
        if any(error not in {"NXDOMAIN", "No address"} for error in errors.values()):
            warnings.append(f"{row['resolver']}: DNS responses incomplete.")
    if observed == 0 or (not addresses and public_observed == 0):
        return S.UNAVAILABLE, warnings
    if failures:
        return S.PARTIAL, warnings
    return (S.OK if addresses else S.NO_DATA), warnings


def dns_address_statuses(report):
    """Per-family completeness for UI fields that otherwise imply no records."""
    statuses = {}
    for family, kind in (("ipv4", "A"), ("ipv6", "AAAA")):
        observed = failures = 0
        has_addresses = bool(report.get("unique_" + family))
        for row in report.get("resolvers", []):
            errors = row.get("errors", {})
            if row.get("server") == "System resolver":
                if errors and errors.get("system") != "No address":
                    failures += 1
                # A negative system result alone is not authoritative.
                continue
            if kind in errors and errors[kind] != "NXDOMAIN":
                failures += 1
            else:
                observed += 1
        if has_addresses:
            statuses[family] = (S.PARTIAL if failures else S.OK).value
        elif not observed:
            statuses[family] = S.UNAVAILABLE.value
        elif failures:
            statuses[family] = S.PARTIAL.value
        else:
            statuses[family] = S.NO_DATA.value
    return statuses


def records_outcome(report):
    records = report.get("records", [])
    complete = [row for row in records if row.get("status") in {"Resolved", "No records", "NXDOMAIN"}]
    warnings = [f"{row.get('type', 'DNS')}: {row.get('error') or 'Lookup incomplete'}"
                for row in records if row not in complete]
    if not complete:
        return S.UNAVAILABLE, warnings
    if warnings:
        return S.PARTIAL, warnings
    return (S.OK if any(row.get("values") for row in complete) else S.NO_DATA), warnings


def verification_outcome(report):
    rows = report.get("results", [])
    complete = [row for row in rows if row.get("status") in {"Resolved", "NXDOMAIN", "No A/AAAA"}
                and not row.get("errors")]
    warnings = [f"{row.get('domain', 'Hostname')}: DNS verification incomplete."
                for row in rows if row not in complete]
    if not complete and not any(row.get("ipv4") or row.get("ipv6") for row in rows):
        return S.UNAVAILABLE, warnings
    if warnings:
        return S.PARTIAL, warnings
    return (S.OK if any(row.get("ipv4") or row.get("ipv6") for row in rows) else S.NO_DATA), warnings


def dns_security_outcome(report):
    fields = ("dnssec", "spf", "dmarc", "caa", "dkim", "mx")
    checks = [(name, report.get(name, {})) for name in fields]
    # DKIM requires a selector. Not verified without one is not provider failure.
    attempted = [(name, row) for name, row in checks if row.get("status") != "Not verified"]
    incomplete = [(name, row) for name, row in attempted
                  if row.get("error") or row.get("status") in {"Unknown", "Unavailable", "Search incomplete", None}]
    warnings = [f"{name.upper()}: {row.get('error') or 'Check incomplete'}" for name, row in incomplete]
    if attempted and len(incomplete) == len(attempted):
        return S.UNAVAILABLE, warnings
    return (S.PARTIAL if incomplete else S.OK), warnings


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
        if item.get("ssl", {}).get("status") in {"Unavailable", "Blocked", "Not checked"}:
            warnings.append(f"TLS not fully checked for {item['ip']}.")
        if (item.get("hosting") or {}).get("error"):
            warnings.append(f"Hosting lookup incomplete for {item['ip']}.")
    useful = (dns_status != S.UNAVAILABLE
              or any(kind not in failed_records for kind in records)
              or (registration and not registration.get("error")))
    if not useful:
        return S.UNAVAILABLE, warnings
    if warnings or dns_status in {S.PARTIAL, S.UNAVAILABLE} or report.get("truncated"):
        return S.PARTIAL, warnings
    # A registered domain with no address is still valid domain intelligence.
    return S.OK, warnings


def outcome(report, kind):
    """Per-report mapping. A negative security finding is not an API failure."""
    status = report.get("status")
    error = report.get("error")
    if kind == "dns_comparison":
        return dns_comparison_outcome(report)
    if kind == "dns_records":
        return records_outcome(report)
    if kind == "dns_verify":
        return verification_outcome(report)
    if kind == "dns_security":
        return dns_security_outcome(report)
    if kind == "domain":
        return domain_outcome(report)
    if kind == "reputation":
        return (legacy_failure(error) if status == "error" else S(status)), (
            report.get("warnings", []) if status == "partial" else []
        )
    if kind == "subdomains":
        if error:
            return legacy_failure(error), []
        if report.get("truncated"):
            return S.PARTIAL, ["Subdomain result limit reached."]
        return (S.OK if report.get("total_found") else S.NO_DATA), []
    if kind == "reverse_ip":
        if error == "IP address not found in VirusTotal":
            return S.NO_DATA, []
        if error:
            return legacy_failure(error), []
        warnings = []
        if report.get("potentially_truncated"):
            warnings.append("More provider records may be available." if report.get("next_cursor")
                            else "Provider pagination could not continue.")
        if report.get("skipped_records"):
            warnings.append("Some resolution records were malformed or incomplete.")
        if warnings:
            return S.PARTIAL, warnings
        return (S.OK if report.get("domains") else S.NO_DATA), []
    if kind == "hosting":
        return ((legacy_failure(error) if error else
                 S.OK if report.get("provider") or report.get("asn") else S.NO_DATA), [])
    if kind == "privacy":
        if error:
            return legacy_failure(error), []
        return (S.OK if any(report.get(k) is not None for k in
                ("is_anonymous", "vpn", "proxy", "tor", "hosting", "risk", "service"))
                else S.NO_DATA), []
    if kind == "bgp":
        return ({"observed": S.OK, "not_observed": S.NO_DATA}.get(status)
                or (legacy_failure(error) if error else S.UNAVAILABLE)), []
    if kind == "hsts":
        return (S.UNAVAILABLE if status == "unavailable" else S.OK), []
    if kind in {"dangling", "wildcard"}:
        if status == "inconclusive":
            resolvers = report.get("resolvers", [])
            useful = (any(row.get("status") in {"exists", "nxdomain"} for row in resolvers)
                      if kind == "dangling" else
                      any(sample.get("status") in {"resolved", "nxdomain", "no_address"}
                          for row in resolvers for sample in row.get("samples", [])))
            return (S.PARTIAL if useful else S.UNAVAILABLE), [report.get("note")]
        return S.OK, []
    if kind in {"cloud", "content"}:
        if report.get("truncated"):
            return S.PARTIAL, [report.get("note") or "Result limit reached."]
        if status == "found":
            return S.OK, []
        if status in {"no_reference", "not_found"}:
            return S.NO_DATA, []
        if report.get("cname_chain") or report.get("references"):
            return S.PARTIAL, [error or report.get("note")]
        return (legacy_failure(error) if error else S.UNAVAILABLE), [report.get("note")]
    if kind == "client":
        if report.get("summary") is None and error:
            http = report.get("http_status")
            if http == 429:
                return S.RATE_LIMITED, []
            if http in {401, 403, 407, 451}:
                return S.BLOCKED, []
            return legacy_failure(error), []
        return S(status), [report.get("note")] if status == "partial" else []
    if kind == "headers":
        if status == "partial" and report.get("security_headers") is None:
            http = report.get("http_status")
            access = report.get("access_status")
            if http == 429:
                return S.RATE_LIMITED, [report.get("analysis_warning")]
            if http in {401, 403, 407, 451} or access == "Challenge detected":
                return S.BLOCKED, [report.get("analysis_warning")]
            return S.UNAVAILABLE, [report.get("analysis_warning")]
        return S(status), [report.get("analysis_warning")]
    if kind == "cors":
        probes = report.get("probes", [])
        if not any(probe.get("status") == "ok" for probe in probes):
            if any(probe.get("http_status") == 429 for probe in probes):
                return S.RATE_LIMITED, ["CORS probe received HTTP 429."]
            if any(probe.get("http_status") in {401, 403, 407, 451}
                   or probe.get("error") == "Challenge response received"
                   or probe.get("error") == "Destination blocked by the public IP policy"
                   for probe in probes):
                return S.BLOCKED, ["CORS probe access was blocked."]
            return S.UNAVAILABLE, ["CORS probes could not be completed."]
        return S(status), []
    if kind == "documents":
        documents = report.get("documents", [])
        if not any(doc.get("status") in {"present", "missing", "unrecognized"} for doc in documents):
            reasons = {doc.get("reason") for doc in documents}
            if "HTTP 429" in reasons:
                return S.RATE_LIMITED, ["A document lookup received HTTP 429."]
            if reasons & {"HTTP 401", "HTTP 403", "HTTP 407", "HTTP 451", "Challenge response"}:
                return S.BLOCKED, ["A document lookup was blocked."]
            return S.UNAVAILABLE, ["Public document lookups could not be completed."]
        if documents and all(doc.get("status") == "missing" for doc in documents):
            return S.NO_DATA, []
        return S(status), []
    if kind == "tls":
        if status == "partial" and not any(row.get("status") != "inconclusive" for row in report.get("versions", [])):
            return S.UNAVAILABLE, []
        return S(status), []
    raise ValueError(f"Unknown API report kind: {kind}")


def wrap(target, source, report, kind, *, cached=None):
    status, warnings = outcome(report, kind)
    message = report.get("error") or report.get("analysis_warning") or (
        report.get("note") if status in TERMINAL else None
    )
    if status == S.PARTIAL and message:
        warnings.append(message)
    return response(target, source, report, status, warnings=warnings,
                    message=message, cached=cached)
