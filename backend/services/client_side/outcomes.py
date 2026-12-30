"""Translate client side observations into API outcomes."""

from schemas.api import APIStatus as S
from services.common.outcomes import failure_status


def client_outcome(report):
    status = report.get("status")
    error = report.get("error")
    if report.get("summary") is None and error:
        http = report.get("http_status")
        if http == 429:
            return S.RATE_LIMITED, []
        if http in {401, 403, 407, 451}:
            return S.BLOCKED, []
        return failure_status(report, S.UNAVAILABLE), []
    return S(status), [report.get("note")] if status == "partial" else []
