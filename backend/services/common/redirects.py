"""Shared redirect traversal state; callers retain their own evidence/policy."""

from services.common.network import MAX_REDIRECTS
from services.common.web_target import resolve_location

REDIRECT_CODES = {301, 302, 303, 307, 308}


class RedirectLimit(ValueError):
    pass


class RedirectLoop(ValueError):
    pass


class RedirectTrail:
    """Count only followed transitions; reject repeated canonical URLs."""

    def __init__(self, initial_url, max_redirects=MAX_REDIRECTS):
        self.current = initial_url
        self.max_redirects = max_redirects
        self.count = 0
        self._visited = {initial_url}

    def __iter__(self):
        # Callers break/return on a terminal response. The bound is shared,
        # even if a future caller forgets to advance the trail.
        return iter(range(self.max_redirects + 1))

    def advance(self, target):
        if self.count >= self.max_redirects:
            raise RedirectLimit("Maximum redirect limit reached")
        if target in self._visited:
            raise RedirectLoop("Redirect loop detected")
        self._visited.add(target)
        self.count += 1
        self.current = target
        return target

    def follow(self, location, normalize):
        if self.count >= self.max_redirects:
            raise RedirectLimit("Maximum redirect limit reached")
        return self.advance(normalize(resolve_location(self.current, location)))
