"""Connection pooling for trusted provider APIs, not analyzed target URLs.

Each call has a fresh requests Session (headers, auth, cookies, redirects and
environment settings). Only the HTTP transport adapter is shared between
threads, so urllib3 can reuse connections even across short-lived executors.
"""
import atexit
from threading import Lock

import requests
from requests.adapters import HTTPAdapter


POOL_ORIGINS = 32
POOL_CONNECTIONS_PER_ORIGIN = 8
MAX_RESPONSE_BYTES = 10 * 1024 * 1024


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
    # Counted after decompression, so a small compressed body cannot expand past it.
    for chunk in response.iter_content(64 * 1024):
        body += chunk
        if len(body) > MAX_RESPONSE_BYTES:
            response.close()
            raise ResponseTooLarge("Provider response exceeds the size limit", response=response)
    response._content = bytes(body)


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
    with requests.Session() as session:
        session.close()  # dispose of the unused default adapters
        session.mount("https://", _ADAPTER)
        session.mount("http://", _ADAPTER)
        try:
            return session.request(method, url, **kwargs)
        finally:
            session.adapters.clear()  # detach the transport before __exit__


def get(url, **kwargs):
    return request("GET", url, **kwargs)


def post(url, **kwargs):
    return request("POST", url, **kwargs)
