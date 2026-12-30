"""Translate dns observations into API outcomes."""

from schemas.api import APIStatus as S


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
    complete = [
        row
        for row in records
        if row.get("status") in {"Resolved", "No records", "NXDOMAIN"}
    ]
    warnings = [
        f"{row.get('type', 'DNS')}: {row.get('error') or 'Lookup incomplete'}"
        for row in records
        if row not in complete
    ]
    if not complete:
        return S.UNAVAILABLE, warnings
    if warnings:
        return S.PARTIAL, warnings
    return (S.OK if any(row.get("values") for row in complete) else S.NO_DATA), warnings


def verification_outcome(report):
    rows = report.get("results", [])
    complete = [
        row
        for row in rows
        if row.get("status") in {"Resolved", "NXDOMAIN", "No A/AAAA"}
        and not row.get("errors")
    ]
    warnings = [
        f"{row.get('domain', 'Hostname')}: DNS verification incomplete."
        for row in rows
        if row not in complete
    ]
    if not complete and not any(row.get("ipv4") or row.get("ipv6") for row in rows):
        return S.UNAVAILABLE, warnings
    if warnings:
        return S.PARTIAL, warnings
    return (
        S.OK if any(row.get("ipv4") or row.get("ipv6") for row in rows) else S.NO_DATA
    ), warnings


def dns_security_outcome(report):
    fields = ("dnssec", "spf", "dmarc", "caa", "dkim", "mx")
    checks = [(name, report.get(name, {})) for name in fields]
    # DKIM requires a selector. Not verified without one is not provider failure.
    attempted = [
        (name, row) for name, row in checks if row.get("status") != "Not verified"
    ]
    incomplete = [
        (name, row)
        for name, row in attempted
        if row.get("error")
        or row.get("status") in {"Unknown", "Unavailable", "Search incomplete", None}
    ]
    warnings = [
        f"{name.upper()}: {row.get('error') or 'Check incomplete'}"
        for name, row in incomplete
    ]
    if attempted and len(incomplete) == len(attempted):
        return S.UNAVAILABLE, warnings
    return (S.PARTIAL if incomplete else S.OK), warnings
