from collections import OrderedDict
from copy import deepcopy
from threading import Lock
from time import monotonic


class ReputationCache:
    """Thread-safe, bounded TTL cache for one reputation provider."""

    def __init__(
        self,
        cacheable_statuses=("ok", "no_data"),
        ttl=20 * 60,
        max_entries=256
    ):
        self._statuses = frozenset(cacheable_statuses)
        self._ttl = ttl
        self._max_entries = max_entries
        self._entries = OrderedDict()
        self._lock = Lock()

    def _remove_expired(self):
        now = monotonic()

        for key, (expires, _) in list(self._entries.items()):
            if expires <= now:
                del self._entries[key]

    def get_or_fetch(self, key, fetch, *, refresh=False):
        # Keep the provider-specific lock during fetch, as before.
        with self._lock:
            self._remove_expired()

            if not refresh and key in self._entries:
                self._entries.move_to_end(key)
                return {
                    **deepcopy(self._entries[key][1]),
                    "cached": True
                }

            result = fetch()

            if result.get("status") in self._statuses:
                self._entries[key] = (
                    monotonic() + self._ttl,
                    deepcopy(result)
                )
                self._entries.move_to_end(key)

                while len(self._entries) > self._max_entries:
                    self._entries.popitem(last=False)

            return {**result, "cached": False}
