"""Pinned, bounded HTTP transport for analyzed sites, not provider API calls."""

import http.client
import ipaddress
import socket
import ssl
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from threading import BoundedSemaphore, Timer

from services.common.deadline import (
    CONNECT_SECONDS,
    DNS_SECONDS,
    HTTP_HOP_SECONDS,
    DeadlineExceeded,
    deadline_scope,
    remaining,
)
from services.common.network import DestinationBlocked, classify_ip, connect_public
from services.common.web_target import validate_destination

# getaddrinfo itself cannot be interrupted portably. Bound outstanding lookups,
# release the slot only when the OS lookup actually returns, and never use
# a DNS answer that arrived after the request deadline.
_DNS_POOL = ThreadPoolExecutor(max_workers=8, thread_name_prefix="sitecheck-dns")
_DNS_SLOTS = BoundedSemaphore(8)


def resolve_public_addresses(domain, port=443):
    timeout = remaining(DNS_SECONDS)
    if not _DNS_SLOTS.acquire(blocking=False):
        raise DeadlineExceeded("DNS resolution workers are busy")
    try:
        future = _DNS_POOL.submit(
            socket.getaddrinfo, domain, port, type=socket.SOCK_STREAM
        )
    except BaseException:
        _DNS_SLOTS.release()
        raise
    future.add_done_callback(lambda _: _DNS_SLOTS.release())
    try:
        records = future.result(timeout=timeout)
    except TimeoutError:
        future.cancel()
        raise DeadlineExceeded("DNS resolution timed out") from None
    remaining()
    addresses = []
    for record in records:
        ip = str(ipaddress.ip_address(record[4][0]))
        category = classify_ip(ip)
        if category != "Public":
            raise DestinationBlocked(f"Blocked destination: {category}", ip)
        if ip not in addresses:
            addresses.append(ip)
    if not addresses:
        raise DestinationBlocked("No public IP addresses found")
    return addresses


class PublicHTTPConnection(http.client.HTTPConnection):
    def __init__(self, domain, address, port=80):
        super().__init__(domain, port=port, timeout=CONNECT_SECONDS)
        self.address = address

    def connect(self):
        self.sock = connect_public(self.address, self.port, remaining(self.timeout))


class PublicHTTPSConnection(http.client.HTTPSConnection):
    def __init__(self, domain, address, port=443):
        super().__init__(
            domain,
            port=port,
            timeout=CONNECT_SECONDS,
            context=ssl.create_default_context(),
        )
        self.address = address

    def connect(self):
        connection = connect_public(self.address, self.port, remaining(self.timeout))
        try:
            connection.settimeout(remaining(self.timeout))
            self.sock = self._context.wrap_socket(connection, server_hostname=self.host)
        except BaseException:
            connection.close()
            raise


def _shutdown(sock):
    try:
        sock.shutdown(socket.SHUT_RDWR)
    except OSError:
        pass


@contextmanager
def response_budget(connection):
    """Interrupt even a peer that drips header/body bytes before idle timeouts.

    A connection belongs to this request only (no pooling on target sites).
    Closing/shutting down this exact socket cannot affect unrelated requests.
    """
    sock = connection.sock
    delay = remaining(HTTP_HOP_SECONDS)
    timer = None
    if isinstance(sock, socket.SocketType):
        sock.settimeout(remaining(CONNECT_SECONDS))
        timer = Timer(delay, _shutdown, args=(sock,))
        timer.daemon = True
        timer.start()
    try:
        yield
        remaining()
    except (OSError, http.client.HTTPException):
        remaining()  # distinguish shutdown at deadline from a peer disconnect
        raise
    finally:
        if timer is not None:
            timer.cancel()


@contextmanager
def open_response(url, *, method="GET", headers=None):
    """One validated hop; no redirect, proxy, cookie jar or body read."""
    from services.common.document_connection import connect_document

    if method not in {"GET", "OPTIONS"}:
        raise ValueError("Unsupported observation method")
    with deadline_scope(HTTP_HOP_SECONDS):
        parsed, port = validate_destination(url)
        addresses = resolve_public_addresses(parsed.hostname, port)
        cls = (
            PublicHTTPSConnection if parsed.scheme == "https" else PublicHTTPConnection
        )
        connection = connect_document(cls, parsed.hostname, addresses, port)
        path = parsed.path or "/"
        if parsed.query:
            path += "?" + parsed.query
        response = None
        try:
            with response_budget(connection):
                connection.request(
                    method,
                    path,
                    headers={
                        "User-Agent": "SiteCheck/1.0",
                        "Connection": "close",
                        **(headers or {}),
                    },
                )
                response = connection.getresponse()
                remaining()
                yield response, connection
        finally:
            try:
                if isinstance(response, http.client.HTTPResponse):
                    response.close()
            finally:
                connection.close()


def fetch_http_response(url):
    parsed, port = validate_destination(url)
    with open_response(url, headers={"Accept": "text/html"}) as (response, connection):
        headers = {}
        for name, value in response.getheaders():
            headers.setdefault(name.lower(), []).append(value)
        return {
            "url": url,
            "protocol": parsed.scheme.upper(),
            "port": port,
            "http_status": response.status,
            "connected_ip": connection.address,
            "headers": headers,
        }
