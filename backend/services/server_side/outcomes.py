"""Translate server side observations into API outcomes."""
from schemas.api import APIStatus as S


def hsts_outcome(report):
    status = report.get("status")
    return (S.UNAVAILABLE if status == "unavailable" else S.OK), []


def headers_outcome(report):
    status = report.get("status")
    if status == "partial" and report.get("security_headers") is None:
        http = report.get("http_status")
        access = report.get("access_status")
        if http == 429:
            return S.RATE_LIMITED, [report.get("analysis_warning")]
        if http in {401, 403, 407, 451} or access == "Challenge detected":
            return S.BLOCKED, [report.get("analysis_warning")]
        return S.UNAVAILABLE, [report.get("analysis_warning")]
    return S(status), [report.get("analysis_warning")]


def cors_outcome(report):
    status = report.get("status")
    error = report.get("error")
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


def documents_outcome(report):
    status = report.get("status")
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


def tls_outcome(report):
    status = report.get("status")
    if status == "partial" and not any(row.get("status") != "inconclusive" for row in report.get("versions", [])):
        return S.UNAVAILABLE, []
    return S(status), []
