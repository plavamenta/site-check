"""Client-side document policy on the common pinned HTTP transport."""

from services.common.document_fetch import (
    ContentUnavailable,
    document_redirect,
    fetch_document_bytes,
    normalize_document_target,
    robots_policy,
)
from services.common.domains import DOMAIN_PATTERN
from services.discovery.cloud_storage import is_storage_endpoint


def normalize_target(hostname, url):
    if not isinstance(hostname, str) or not DOMAIN_PATTERN.fullmatch(hostname):
        raise ContentUnavailable("Invalid client-side hostname")
    return normalize_document_target(
        hostname, url, storage_endpoint=is_storage_endpoint
    )


def redirect_target(hostname, current_url, location):
    return document_redirect(hostname, current_url, location, normalize_target)


def fetch_document(hostname, url, limit, media_types):
    return fetch_document_bytes(normalize_target(hostname, url), limit, media_types)


def load_robots_policy(hostname, scheme):
    return robots_policy(
        hostname,
        normalize_target(hostname, f"{scheme}://{hostname}/robots.txt"),
        fetch_document,
        redirect_target,
        client_error_is_missing=True,
    )
