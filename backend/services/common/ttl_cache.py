"""Bounded, process-local TTL cache with per-key request coalescing."""
from collections import OrderedDict
from concurrent.futures import Future
from copy import deepcopy
from threading import Lock
from time import monotonic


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
        with self._lock:
            now = monotonic()
            for old_key, (expires, _) in list(self._entries.items()):
                if expires <= now:
                    del self._entries[old_key]

            future = self._pending.get(key)
            if refresh and future is None:
                self._entries.pop(key, None)

            hit = not refresh and future is None and key in self._entries
            if hit:
                self._entries.move_to_end(key)
                snapshot = self._entries[key][1]
            else:
                owner = future is None
                if owner:
                    future = Future()
                    self._pending[key] = future

        if hit:
            result = deepcopy(snapshot)
            if self._mark_cached:
                result["cached"] = True
            return result

        if not owner:
            return deepcopy(future.result())

        try:
            result = fetch()
            if self._mark_cached:
                result = {**result, "cached": False}
            snapshot = deepcopy(result)
            if self._cacheable(snapshot):
                with self._lock:
                    self._entries[key] = (monotonic() + self._ttl, snapshot)
                    self._entries.move_to_end(key)
                    while len(self._entries) > self._max_entries:
                        self._entries.popitem(last=False)

            future.set_result(snapshot)
            return result

        except BaseException as error:
            future.set_exception(error)
            raise

        finally:
            with self._lock:
                self._pending.pop(key, None)
