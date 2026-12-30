"""Provider-specific cache policy; storage and synchronization live in TTLCache."""

from services.common.ttl_cache import TTLCache


def create_reputation_cache(cacheable_statuses=("ok", "no_data")):
    statuses = frozenset(cacheable_statuses)
    return TTLCache(
        ttl=20 * 60,
        max_entries=256,
        cacheable=lambda report: report.get("status") in statuses,
    )
