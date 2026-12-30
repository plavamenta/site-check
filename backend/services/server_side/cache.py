"""Shared server-side report cache, keyed by analysis kind and target."""

from services.common.ttl_cache import TTLCache

CACHE_TTL = 20 * 60
CACHE_MAX_ENTRIES = 256

CACHE = TTLCache(
    ttl=CACHE_TTL,
    max_entries=CACHE_MAX_ENTRIES,
    cacheable=lambda report: report.get("status") == "ok",
)
