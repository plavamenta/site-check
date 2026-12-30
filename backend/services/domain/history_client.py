"""Bounded JSON reads from fixed history-provider endpoints."""

import json

import requests

from schemas.api import APIStatus
from services.common import provider_http
from services.common.deadline import DeadlineExceeded, remaining, within_deadline


class HistoryProviderError(Exception):
    def __init__(self, status, message):
        super().__init__(message)
        self.status = APIStatus(status)


@within_deadline(25)
def fetch_history_json(
    url, source, *, params, headers=None, max_bytes, not_found_empty=False
):
    """No redirect following, no returned provider URL fetching, bounded body."""
    try:
        with provider_http.get(
            url,
            params=params,
            headers={"Accept": "application/json", **(headers or {})},
            timeout=(4, 15),
            allow_redirects=False,
            stream=True,
        ) as response:
            status = response.status_code
            if status == 404 and not_found_empty:
                return None
            if status == 429:
                raise HistoryProviderError(
                    APIStatus.RATE_LIMITED, f"{source} quota or request limit reached."
                )
            if status in {401, 403}:
                raise HistoryProviderError(
                    APIStatus.BLOCKED, f"{source} access denied."
                )
            if status != 200:
                raise HistoryProviderError(
                    APIStatus.UNAVAILABLE, f"{source} returned HTTP {status}."
                )

            body = bytearray()
            for chunk in response.iter_content(chunk_size=64 * 1024):
                remaining()
                if len(body) + len(chunk) > max_bytes:
                    raise HistoryProviderError(
                        APIStatus.UNAVAILABLE,
                        f"{source} response exceeded the supported size.",
                    )
                body.extend(chunk)

            remaining()
            try:
                return json.loads(body)
            except (ValueError, UnicodeError, RecursionError) as error:
                raise HistoryProviderError(
                    APIStatus.ERROR, f"Invalid JSON from {source}."
                ) from error
    except (requests.Timeout, DeadlineExceeded) as error:
        raise HistoryProviderError(
            APIStatus.UNAVAILABLE, f"{source} request timed out."
        ) from error
    except requests.RequestException as error:
        raise HistoryProviderError(
            APIStatus.UNAVAILABLE, f"Unable to connect to {source}."
        ) from error
