from collections import OrderedDict
from concurrent.futures import Future
from copy import deepcopy
from threading import Lock
from time import monotonic


class TTLCache:
    def __init__(self, *, ttl, max_entries, cacheable):
        self._ttl = ttl
        self._max_entries = max_entries
        self._cacheable = cacheable
        self._entries = OrderedDict()
        self._pending = {}
        self._lock = Lock()

    def get_or_fetch(self, key, fetch):
        with self._lock:
            now = monotonic()

            for old_key, (expires, _) in list(self._entries.items()):
                if expires <= now:
                    del self._entries[old_key]

            if key in self._entries:
                self._entries.move_to_end(key)
                return deepcopy(self._entries[key][1])

            future = self._pending.get(key)
            owner = future is None

            if owner:
                future = Future()
                self._pending[key] = future

        if not owner:
            return deepcopy(future.result())

        try:
            result = fetch()
            snapshot = deepcopy(result)

            if self._cacheable(snapshot):
                with self._lock:
                    self._entries[key] = (
                        monotonic() + self._ttl,
                        snapshot
                    )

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