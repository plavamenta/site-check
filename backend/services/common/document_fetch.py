"""Shared document retrieval and robots handling without discovery dependencies."""

from time import sleep

from protego import Protego

from schemas.api import APIStatus as S
from services.common.deadline import remaining
from services.common.http_client import open_response
from services.common.outcomes import ServiceFailure, http_failure
from services.common.redirects import (
    REDIRECT_CODES,
    RedirectLimit,
    RedirectLoop,
    RedirectTrail,
)
from services.common.web_target import (
    InvalidURLSyntax,
    ScopeBlocked,
    normalize_same_host,
    resolve_location,
)

HTML_LIMIT = 1024 * 1024
ROBOTS_LIMIT = 512 * 1024


class ContentUnavailable(ServiceFailure):
    pass


class UnexpectedContentType(ContentUnavailable):
    def __init__(self, content_type):
        super().__init__("Unexpected document content type")
        self.content_type = content_type


def normalize_document_target(hostname, url, *, storage_endpoint, https_only=False):
    if storage_endpoint(hostname):
        raise ContentUnavailable(
            "Direct storage endpoints are not fetched", S.BLOCKED, "POLICY_BLOCKED"
        )
    try:
        return normalize_same_host(hostname, url, https_only=https_only)
    except ScopeBlocked as exc:
        raise ContentUnavailable(str(exc), S.BLOCKED, "POLICY_BLOCKED") from exc
    except InvalidURLSyntax as exc:
        raise ContentUnavailable(
            "Invalid redirect path", S.ERROR, "INVALID_TARGET"
        ) from exc


def document_redirect(hostname, current_url, location, normalize):
    try:
        target = resolve_location(current_url, location)
    except ValueError as exc:
        raise ContentUnavailable(
            "Missing or invalid redirect Location", S.ERROR, "INVALID_REDIRECT"
        ) from exc
    return normalize(hostname, target)


def fetch_document_bytes(url, limit, media_types):
    """Return bounded bytes only for allowed 200 responses; don't follow redirects."""
    with open_response(
        url,
        headers={
            "Accept": ", ".join(media_types),
            "Accept-Encoding": "identity",
        },
    ) as (response, _):
        status = response.status
        if response.getheader("CF-Mitigated", "").strip().lower() == "challenge":
            raise ContentUnavailable(
                "Bot challenge detected", S.BLOCKED, "POLICY_BLOCKED"
            )
        if status in REDIRECT_CODES:
            locations = [v for k, v in response.getheaders() if k.lower() == "location"]
            return status, None, False, locations[0] if len(locations) == 1 else None
        if status != 200:
            return status, None, False, None
        content_type = (
            response.getheader("Content-Type", "").split(";", 1)[0].strip().lower()
        )
        if content_type not in media_types:
            raise UnexpectedContentType(content_type)
        encoding = response.getheader("Content-Encoding", "identity").strip().lower()
        if encoding not in ("", "identity"):
            raise ContentUnavailable("Unsupported content encoding")
        body = response.read(limit + 1)
        return status, body[:limit], len(body) > limit, None


def robots_policy(hostname, url, fetch, redirect, *, client_error_is_missing=False):
    """Retain discovery's stricter policy and client's RFC 9309 handling."""
    trail = RedirectTrail(url)
    for _ in trail:
        try:
            status, body, truncated, location = fetch(
                hostname, trail.current, ROBOTS_LIMIT, ("text/plain",)
            )
        except UnexpectedContentType as exc:
            if client_error_is_missing and exc.content_type in (
                "text/html",
                "application/xhtml+xml",
            ):
                return None
            raise
        if status in REDIRECT_CODES:
            try:
                target = redirect(hostname, trail.current, location)
                trail.advance(target)
            except RedirectLimit as exc:
                raise ContentUnavailable(
                    "Robots redirect limit reached", S.ERROR, "REDIRECT_LIMIT"
                ) from exc
            except RedirectLoop as exc:
                raise ContentUnavailable(
                    "Robots redirect loop detected", S.ERROR, "REDIRECT_LOOP"
                ) from exc
            continue
        missing = (
            (400 <= status < 500 and status != 429)
            if client_error_is_missing
            else status in (404, 410)
        )
        if missing:
            return None
        if status != 200 or body is None or truncated:
            raise ContentUnavailable(
                f"Robots policy unavailable (HTTP {status})",
                http_failure(status) if status != 200 else S.UNAVAILABLE,
                "ROBOTS_UNAVAILABLE",
            )
        return Protego.parse(body.decode("utf-8", errors="replace"))
    raise ContentUnavailable("Robots policy unavailable")


def check_robots(robots, url):
    if robots is None:
        return
    if not robots.can_fetch(url, "SiteCheck"):
        raise ContentUnavailable(
            "Robots policy disallows this page", S.BLOCKED, "POLICY_BLOCKED"
        )
    delay = robots.crawl_delay("SiteCheck") or 0
    rate = robots.request_rate("SiteCheck")
    if rate is not None or delay > 2:
        raise ContentUnavailable("Robots policy requires deferred crawling")
    if delay > 0:
        left = remaining()
        if left is not None and delay >= left:
            raise ContentUnavailable(
                "Collection time budget reached", S.UNAVAILABLE, "TIMEOUT"
            )
        sleep(delay)
