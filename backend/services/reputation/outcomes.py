"""Translate reputation observations into API outcomes."""

from schemas.api import APIStatus as S
from services.common.outcomes import failure_status


def reputation_outcome(report):
    status = report.get("status")
    return (failure_status(report) if status == "error" else S(status)), (
        report.get("warnings", []) if status == "partial" else []
    )
