from collections import OrderedDict
from concurrent.futures import Future
from copy import deepcopy
from threading import Lock
from time import monotonic


class DNSComparisonCache:
    """Short-lived, bounded cache with one in-flight comparison per domain."""

    def __init__(self, ttl=30, max_entries=128):
        self._ttl = ttl
        self._max_entries = max_entries
        self._entries = OrderedDict()
        self._inflight = {}
        self._lock = Lock()

    @staticmethod
    def _cacheable(result):
        return bool(
            result["resolvers"]
            and (result["unique_ipv4"] or result["unique_ipv6"])
            and all(not resolver["errors"] for resolver in result["resolvers"])
        )

    def get_or_lookup(self, domain, lookup):
        with self._lock:
            now = monotonic()

            for key, (expires, _) in list(self._entries.items()):
                if expires <= now:
                    del self._entries[key]

            if domain in self._entries:
                self._entries.move_to_end(domain)
                return {**deepcopy(self._entries[domain][1]), "cached": True}

            future = self._inflight.get(domain)
            owner = future is None

            if owner:
                future = Future()
                self._inflight[domain] = future

        # Waiting callers share the existing comparison without locking
        # unrelated domains or starting a second set of DNS queries.
        if not owner:
            return deepcopy(future.result())

        try:
            result = lookup(domain)
            result = {**result, "cached": False}
            snapshot = deepcopy(result)

            if self._cacheable(snapshot):
                with self._lock:
                    self._entries[domain] = (
                        monotonic() + self._ttl,
                        snapshot,
                    )
                    self._entries.move_to_end(domain)

                    while len(self._entries) > self._max_entries:
                        self._entries.popitem(last=False)

            future.set_result(snapshot)
            return result

        except BaseException as error:
            # Release waiting callers even if the underlying lookup fails.
            future.set_exception(error)
            raise

        finally:
            with self._lock:
                self._inflight.pop(domain, None)
