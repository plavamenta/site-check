"""Explicit outcome translation at the API boundary, not inside findings."""

from datetime import datetime, timezone

from schemas.api import APIStatus as S
from services.common.outcomes import TERMINAL, failure_code, public_report

DEFAULT_ERRORS = {
    S.UNAVAILABLE: "The lookup could not be completed.",
    S.BLOCKED: "The requested lookup was blocked.",
    S.RATE_LIMITED: "The provider rate limit was reached. Try again later.",
    S.ERROR: "The lookup failed.",
}


def utc_now():
    return datetime.now(timezone.utc).isoformat()


def response(
    target,
    source,
    data,
    status=S.OK,
    *,
    warnings=(),
    message=None,
    code=None,
    cached=None,
    checked_at=None,
):
    status = S(status)
    warnings = list(dict.fromkeys(w for w in warnings if w))
    if status == S.PARTIAL and not warnings:
        warnings = [
            "Some checks could not be completed. Review the available evidence."
        ]
    return {
        "status": status.value,
        "target": target,
        "source": source,
        "checked_at": checked_at
        or data.get("checked_at")
        or data.get("queried_at")
        or utc_now(),
        "cached": cached if cached is not None else data.get("cached"),
        "data": data,
        "warnings": warnings,
        "error": {
            "code": code or status.value.upper(),
            "message": message or DEFAULT_ERRORS[status],
        }
        if status in TERMINAL
        else None,
    }


def wrap(target, source, report, result, *, cached=None):
    """Serialize an already classified result; no report-specific policy."""
    status, warnings = result
    message = (
        report.get("error")
        or report.get("analysis_warning")
        or (report.get("note") if status in TERMINAL else None)
    )
    if status == S.PARTIAL and message:
        warnings = [*warnings, message]
    return response(
        target,
        source,
        public_report(report),
        status,
        warnings=warnings,
        message=message,
        code=failure_code(report),
        cached=cached,
    )


def respond(target, source, report, classify, *, cached=None):
    return wrap(target, source, report, classify(report), cached=cached)
