"""Request-scoped cooperative cancellation, including coalesced operations."""

from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from contextvars import ContextVar
from threading import Event, Lock

_current = ContextVar("analysis_cancellation", default=None)


class AnalysisCancelled(Exception):
    """No client remains interested in the analysis."""


class CancellationToken:
    def __init__(self):
        self._event = Event()

    def cancel(self):
        self._event.set()

    def cancelled(self):
        return self._event.is_set()


class SharedCancellation:
    """Cancel a single-flight operation only when every subscriber disconnects.

    A cancellation observed by the operation cannot be reversed by a late join.
    """

    def __init__(self):
        self._lock = Lock()
        self._subscribers = {}
        self._cancelled = False

    def subscribe(self, token):
        with self._lock:
            if self._cancelled:
                return None
            subscriber = object()
            self._subscribers[subscriber] = token
            return subscriber

    def unsubscribe(self, subscriber):
        with self._lock:
            self._subscribers.pop(subscriber, None)

    def cancelled(self):
        with self._lock:
            if not self._cancelled:
                self._cancelled = all(
                    token is not None and token.cancelled()
                    for token in self._subscribers.values()
                )
            return self._cancelled


def current_cancellation():
    return _current.get()


def check_cancelled(token=None):
    if token is None:
        token = current_cancellation()
    if token is not None and token.cancelled():
        raise AnalysisCancelled()


@contextmanager
def cancellation_scope(token):
    previous = _current.set(token)
    try:
        yield
    finally:
        _current.reset(previous)


class AnalysisExecutor(ThreadPoolExecutor):
    """Propagate cancellation into a request's bounded parallel lookups.

    Running OS/library calls still finish according to their own timeouts.
    Queued calls do not start after cancellation.
    """

    def submit(self, fn, /, *args, **kwargs):
        token = current_cancellation()

        def run():
            with cancellation_scope(token):
                check_cancelled()
                result = fn(*args, **kwargs)
                check_cancelled()
                return result

        return super().submit(run)
