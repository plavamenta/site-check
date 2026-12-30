"""Monotonic budgets for synchronous network operations.

Nested callers can shorten a budget, never restart or extend it.
"""

from contextlib import contextmanager
from contextvars import ContextVar
from functools import wraps
from time import monotonic

from services.common.cancellation import check_cancelled

CONNECT_SECONDS = 5
DNS_SECONDS = 5
HTTP_HOP_SECONDS = 12
SERVER_ANALYSIS_SECONDS = 35
DOCUMENT_ANALYSIS_SECONDS = 17
CONTENT_ANALYSIS_SECONDS = 13
PUBLIC_DOCUMENT_SECONDS = 20

_deadline = ContextVar("network_deadline", default=None)


class DeadlineExceeded(TimeoutError):
    """The network operation's absolute time budget expired."""


def current_deadline():
    return _deadline.get()


def remaining(cap=None):
    check_cancelled()
    end = current_deadline()
    if end is None:
        return cap
    left = end - monotonic()
    if left <= 0:
        raise DeadlineExceeded("Network time budget reached")
    return min(left, cap) if cap is not None else left


@contextmanager
def deadline_scope(seconds=None, *, expires_at=None):
    if seconds is not None:
        requested = monotonic() + seconds
        expires_at = min(requested, expires_at) if expires_at is not None else requested
    parent = current_deadline()
    if parent is not None:
        expires_at = min(parent, expires_at) if expires_at is not None else parent
    token = _deadline.set(expires_at)
    try:
        yield
    finally:
        _deadline.reset(token)


def within_deadline(seconds):
    def decorate(function):
        @wraps(function)
        def run(*args, **kwargs):
            with deadline_scope(seconds):
                return function(*args, **kwargs)

        return run

    return decorate
