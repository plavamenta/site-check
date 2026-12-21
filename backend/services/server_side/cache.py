from collections import OrderedDict
from threading import Lock
from time import monotonic
from copy import deepcopy


# ==================== CACHE CONFIGURATION ====================

CACHE_TTL = 20 * 60
CACHE_MAX_ENTRIES = 256

_cache = OrderedDict()
_lock = Lock()


# ==================== REMOVE EXPIRED ENTRIES ====================

def remove_expired():

    now = monotonic()

    for key, (expires, _) in list(_cache.items()):

        if expires <= now:
            del _cache[key]


# ==================== RETRIEVE CACHED RESULT ====================

def get_cached_result(key):

    with _lock:

        remove_expired()

        if key not in _cache:
            return None

        _cache.move_to_end(key)

        return deepcopy(_cache[key][1])


# ==================== STORE RESULT ====================

def set_cached_result(key, result):

    if result.get("status") != "ok":
        return

    with _lock:

        remove_expired()

        _cache[key] = (
            monotonic() + CACHE_TTL,
            deepcopy(result)
        )

        _cache.move_to_end(key)

        while len(_cache) > CACHE_MAX_ENTRIES:

            _cache.popitem(last=False)