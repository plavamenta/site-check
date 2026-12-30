"""Connection pooling for trusted provider APIs, not analyzed target URLs.

Each call has a fresh requests Session (headers, auth, cookies, redirects and
environment settings). Only the HTTP transport adapter is shared between
threads, so urllib3 can reuse connections even across short-lived executors.
"""

import atexit
from threading import Lock

import requests
from requests.adapters import HTTPAdapter

from services.common.cancellation import AnalysisCancelled, check_cancelled
from services.common.deadline import (
    DeadlineExceeded,
    current_deadline,
    deadline_scope,
    remaining,
)

POOL_ORIGINS = 32
POOL_CONNECTIONS_PER_ORIGIN = 8
MAX_RESPONSE_BYTES = 10 * 1024 * 1024
DEFAULT_PROVIDER_TIMEOUT = (5, 15)


class ResponseTooLarge(requests.RequestException):
    """A provider sent more than SiteCheck is willing to hold in memory."""


class _ProviderAdapter(HTTPAdapter):
    def __init__(self, **kwargs):
        self._proxy_lock = Lock()
        super().__init__(**kwargs)

    def proxy_manager_for(self, proxy, **proxy_kwargs):
        # urllib3 pools are thread-safe; requests' lazy proxy-manager
        # initialization also needs to be serialized. No network I/O here.
        with self._proxy_lock:
            return super().proxy_manager_for(proxy, **proxy_kwargs)

    def send(self, request, **kwargs):
        response = super().send(request, **kwargs)
        # Streaming callers apply their own, smaller limits.
        if not kwargs.get("stream"):
            _read_bounded(response)
        return response


def _read_bounded(response):
    body = bytearray()
    # The provider adapter itself is pooled, so close only this response on failure.
    try:
        for chunk in response.iter_content(64 * 1024):
            remaining()
            body += chunk
            if len(body) > MAX_RESPONSE_BYTES:
                raise ResponseTooLarge(
                    "Provider response exceeds the size limit", response=response
                )
        remaining()
        response._content = bytes(body)
    except DeadlineExceeded:
        response.close()
        raise requests.Timeout("Provider time budget reached") from None
    except BaseException:
        response.close()
        raise


_ADAPTER = _ProviderAdapter(
    pool_connections=POOL_ORIGINS,
    pool_maxsize=POOL_CONNECTIONS_PER_ORIGIN,
    pool_block=False,
    max_retries=0,
)
atexit.register(_ADAPTER.close)


def request(method, url, **kwargs):
    """Send a provider request using existing requests semantics.

    With stream=True the caller must consume or close the response (use a
    context manager). Otherwise requests reads the body before returning it.
    The process owns the adapter; disposing of an individual Session must
    not close the transport pool or another caller's active response.
    """
    check_cancelled()
    timeout = kwargs.get("timeout")
    if timeout is None:
        timeout = DEFAULT_PROVIDER_TIMEOUT
    if current_deadline() is not None:
        try:
            left = remaining()
        except DeadlineExceeded:
            raise requests.Timeout("Provider time budget reached") from None
        if isinstance(timeout, tuple):
            timeout = tuple(
                min(value, left) if value is not None else left for value in timeout
            )
        elif isinstance(timeout, (float, int)):
            timeout = min(timeout, left)
    kwargs["timeout"] = timeout
    # Preserve Requests' connect/read options. The monotonic budget additionally
    # prevents accepting an already expired response or resetting the budget
    # on each yielded body chunk. Streamed callers own the body deadline.
    if isinstance(timeout, (int, float)):
        budget = 2 * timeout
    elif isinstance(timeout, tuple) and all(
        isinstance(value, (int, float)) for value in timeout
    ):
        budget = sum(timeout)
    else:
        budget = sum(DEFAULT_PROVIDER_TIMEOUT)
    result = None
    try:
        with deadline_scope(budget):
            with requests.Session() as session:
                session.close()  # dispose of unused default adapters
                session.mount("https://", _ADAPTER)
                session.mount("http://", _ADAPTER)
                try:
                    result = session.request(method, url, **kwargs)
                    remaining()
                    return result
                finally:
                    session.adapters.clear()
    except AnalysisCancelled:
        if isinstance(result, requests.Response):
            result.close()
        raise
    except DeadlineExceeded:
        if isinstance(result, requests.Response):
            result.close()
        raise requests.Timeout("Provider time budget reached") from None


def get(url, **kwargs):
    return request("GET", url, **kwargs)


def post(url, **kwargs):
    return request("POST", url, **kwargs)
