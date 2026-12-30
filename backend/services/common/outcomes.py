"""Typed service failures, independent of diagnostic message wording."""
from schemas.api import APIStatus as S

TERMINAL = {S.UNAVAILABLE, S.BLOCKED, S.RATE_LIMITED, S.ERROR}


def mark_failure(report, status, code, message):
    status = S(status)
    if status not in TERMINAL:
        raise ValueError("Expected a terminal failure")
    report.update(error=message, _failure={"status": status.value, "code": code})
    return report


def failure_status(report, default=S.ERROR):
    failure = report.get("_failure")
    return S(failure["status"]) if failure else default


def failure_code(report):
    return (report.get("_failure") or {}).get("code")


def public_report(report):
    return {key: value for key, value in report.items() if key != "_failure"}


def http_failure(status):
    if status == 429:
        return S.RATE_LIMITED
    if status in (401, 403, 407, 451):
        return S.BLOCKED
    if status >= 500:
        return S.UNAVAILABLE
    return S.ERROR


class ServiceFailure(Exception):
    def __init__(self, message, status=S.UNAVAILABLE, code="LOOKUP_UNAVAILABLE"):
        super().__init__(message)
        self.status = S(status)
        self.code = code


class ProviderPayloadError(ValueError):
    """Malformed provider data; never include the raw payload in the message."""


def json_object(response):
    try:
        return object_value(response.json())
    except ValueError:
        raise ProviderPayloadError("Invalid provider response") from None


def object_value(value):
    if not isinstance(value, dict):
        raise ProviderPayloadError("Invalid provider object")
    return value


def array_value(value):
    if not isinstance(value, list):
        raise ProviderPayloadError("Invalid provider array")
    return value


def optional_text(value):
    if value is not None and not isinstance(value, str):
        raise ProviderPayloadError("Invalid provider text")
    return value


def text_array(value):
    values = array_value(value)
    if not all(isinstance(item, str) for item in values):
        raise ProviderPayloadError("Invalid provider text array")
    return values

def optional_integer(value, *, minimum=0):
    if value is not None and (type(value) is not int or value < minimum):
        raise ProviderPayloadError("Invalid provider integer")
    return value


def optional_boolean(value):
    if value is not None and type(value) is not bool:
        raise ProviderPayloadError("Invalid provider boolean")
    return value
