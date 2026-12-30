"""Bounded, process-local TTL cache with per-key request coalescing."""

from collections import OrderedDict
from concurrent.futures import Future
from concurrent.futures import TimeoutError as FutureTimeout
from copy import deepcopy
from threading import Lock
from time import monotonic

from services.common.cancellation import (
    AnalysisCancelled,
    SharedCancellation,
    cancellation_scope,
    check_cancelled,
    current_cancellation,
)


class TTLCache:
    def __init__(self, *, ttl, max_entries, cacheable, mark_cached=True):
        if ttl <= 0 or max_entries < 1:
            raise ValueError("TTL and cache capacity must be positive")
        self._ttl = ttl
        self._max_entries = max_entries
        self._cacheable = cacheable
        self._mark_cached = mark_cached
        self._entries = OrderedDict()
        self._pending = {}
        self._lock = Lock()

    def get_if_present(self, key):
        """Read a completed snapshot without triggering a new provider call."""
        with self._lock:
            entry = self._entries.get(key)
            if entry is None or key in self._pending:
                return None
            expires, snapshot = entry
            if expires <= monotonic():
                self._entries.pop(key, None)
                return None
            self._entries.move_to_end(key)

        result = deepcopy(snapshot)
        if self._mark_cached:
            result["cached"] = True
        return result

    def get_or_fetch(self, key, fetch, *, refresh=False):
        """Return an isolated snapshot, or run one fetch for this key.

        Neither provider calls nor waiting for another request hold the lock.
        The TTL starts on completion. Failed refreshes leave no stale entry.
        Concurrent callers sharing a live operation receive cached=False;
        cached=True means a completed, unexpired snapshot was reused.
        Set mark_cached=False for internal values without report metadata.
        """
        client = current_cancellation()
        while True:
            check_cancelled(client)
            with self._lock:
                now = monotonic()
                for old_key, (expires, _) in list(self._entries.items()):
                    if expires <= now:
                        del self._entries[old_key]

                pending = self._pending.get(key)
                if refresh and pending is None:
                    self._entries.pop(key, None)

                hit = not refresh and pending is None and key in self._entries
                if hit:
                    self._entries.move_to_end(key)
                    snapshot = self._entries[key][1]
                else:
                    owner = pending is None
                    if owner:
                        pending = (Future(), SharedCancellation())
                        self._pending[key] = pending
                    future, operation = pending
                    subscriber = operation.subscribe(client)

            if hit:
                result = deepcopy(snapshot)
                if self._mark_cached:
                    result["cached"] = True
                return result

            if subscriber is not None:
                break

            # A previous worker is already being terminated. Wait for its
            # cleanup before starting a fresh operation for the new client.
            try:
                self._wait(future, client)
            except AnalysisCancelled:
                check_cancelled(client)

        if not owner:
            try:
                return deepcopy(self._wait(future, client))
            finally:
                operation.unsubscribe(subscriber)

        try:
            with cancellation_scope(operation):
                check_cancelled()
                result = fetch()
                check_cancelled()
            if self._mark_cached:
                result = result.copy()
                result["cached"] = False
            snapshot = deepcopy(result)
            if self._cacheable(snapshot):
                with self._lock:
                    self._entries[key] = (monotonic() + self._ttl, snapshot)
                    self._entries.move_to_end(key)
                    while len(self._entries) > self._max_entries:
                        self._entries.popitem(last=False)

        except BaseException as error:
            with self._lock:
                self._pending.pop(key, None)
            future.set_exception(error)
            raise

        else:
            with self._lock:
                self._pending.pop(key, None)
            future.set_result(snapshot)
        finally:
            operation.unsubscribe(subscriber)

        # The owner may have disconnected while another client still needed
        # the result. Publish the snapshot first; only then abandon its reply.
        check_cancelled(client)
        return result

    @staticmethod
    def _wait(future, client):
        if client is None:
            return future.result()
        while True:
            check_cancelled(client)
            try:
                result = future.result(timeout=0.1)
            except FutureTimeout:
                # A fetch itself can raise TimeoutError, not just the wait.
                if future.done():
                    return future.result()
                continue
            check_cancelled(client)
            return result
