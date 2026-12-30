"""Translate network observations into API outcomes."""

from schemas.api import APIStatus as S
from services.common.outcomes import failure_status


def hosting_outcome(report):
    error = report.get("error")
    return (
        (
            failure_status(report)
            if error
            else S.OK
            if report.get("provider") or report.get("asn")
            else S.NO_DATA
        ),
        [],
    )


def bgp_outcome(report):
    status = report.get("status")
    error = report.get("error")
    return (
        {"observed": S.OK, "not_observed": S.NO_DATA}.get(status)
        or (failure_status(report, S.UNAVAILABLE) if error else S.UNAVAILABLE)
    ), []
