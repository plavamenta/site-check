"""Verify real keep-alive reuse against a local HTTP/1.1 server only."""

import ipaddress
import json
import ssl
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from threading import Lock, Thread
from unittest.mock import patch

import pytest
import requests
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

from services.common import provider_http


class CountingServer(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self, *args):
        self.accepted = 0
        self.count_lock = Lock()
        super().__init__(*args)

    def get_request(self):
        connection, address = super().get_request()
        with self.count_lock:
            self.accepted += 1
        return connection, address


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *args):
        pass

    def respond(self, status, body, **headers):
        self.send_response(status)
        self.send_header("Content-Length", str(len(body)))
        for name, value in headers.items():
            self.send_header(name, value)
        self.end_headers()
        try:
            self.wfile.write(body)
        except (BrokenPipeError, ConnectionResetError):
            # Closing a partially read streamed response is intentional.
            pass

    def do_GET(self):
        if self.path == "/redirect":
            self.respond(302, b"", Location="/echo")
            return
        if self.path == "/large":
            self.respond(200, b"x" * (256 * 1024))
            return
        body = json.dumps(
            {
                "authorization": self.headers.get("Authorization"),
                "api_key": self.headers.get("x-apikey"),
                "cookie": self.headers.get("Cookie"),
                "path": self.path,
            }
        ).encode()
        self.respond(200, body, **{"Set-Cookie": "provider=private; Path=/"})

    def do_POST(self):
        body = self.rfile.read(int(self.headers["Content-Length"]))
        self.respond(200, body)


@pytest.fixture
def local_providers(monkeypatch):
    # Prevent inherited proxy variables from routing local test traffic.
    monkeypatch.setenv("NO_PROXY", "*")
    monkeypatch.setenv("no_proxy", "*")
    adapter = provider_http._ProviderAdapter(
        pool_connections=4, pool_maxsize=1, pool_block=False, max_retries=0
    )
    monkeypatch.setattr(provider_http, "_ADAPTER", adapter)
    servers = []

    def start(tls_context=None):
        server = CountingServer(("127.0.0.1", 0), Handler)
        scheme = "http"
        if tls_context is not None:
            server.socket = tls_context.wrap_socket(server.socket, server_side=True)
            scheme = "https"
        worker = Thread(target=server.serve_forever, daemon=True)
        worker.start()
        servers.append((server, worker))
        return f"{scheme}://127.0.0.1:{server.server_port}", server

    try:
        yield start
    finally:
        adapter.close()
        for server, worker in servers:
            server.shutdown()
            server.server_close()
            worker.join(timeout=3)


def test_connection_reused_across_short_lived_worker_threads(local_providers):
    url, server = local_providers()
    for _ in range(3):
        with ThreadPoolExecutor(max_workers=1) as pool:
            result = pool.submit(provider_http.get, url + "/echo", timeout=2).result(
                timeout=4
            )
        assert result.status_code == 200
    assert server.accepted == 1


def test_sessions_isolate_cookies_and_auth_even_on_reused_connection(local_providers):
    url, server = local_providers()
    first = provider_http.get(
        url + "/echo",
        timeout=2,
        headers={
            "Authorization": "Bearer first",
            "x-apikey": "first-key",
        },
        cookies={"client": "first-cookie"},
    ).json()
    second = provider_http.get(
        url + "/echo", timeout=2, headers={"x-apikey": "second-key"}
    ).json()
    assert first["authorization"] == "Bearer first"
    assert first["api_key"] == "first-key"
    assert first["cookie"] == "client=first-cookie"
    assert second["authorization"] is None
    assert second["api_key"] == "second-key"
    assert second["cookie"] is None
    assert server.accepted == 1


def test_two_origins_get_distinct_transport_connections(local_providers):
    url_a, server_a = local_providers()
    url_b, server_b = local_providers()
    for url in (url_a, url_b, url_a, url_b):
        assert provider_http.get(url, timeout=2).status_code == 200
    assert server_a.accepted == 1
    assert server_b.accepted == 1


def test_streaming_context_releases_connection_after_full_read(local_providers):
    url, server = local_providers()
    with provider_http.get(url + "/large", timeout=2, stream=True) as response:
        size = sum(len(chunk) for chunk in response.iter_content(chunk_size=8192))
    assert size == 256 * 1024
    assert provider_http.get(url, timeout=2).status_code == 200
    assert server.accepted == 1


def test_early_stream_close_does_not_poison_next_lookup(local_providers):
    url, server = local_providers()
    with provider_http.get(url + "/large", timeout=2, stream=True) as response:
        assert next(response.iter_content(chunk_size=32)) == b"x" * 32
    assert provider_http.get(url, timeout=2).json()["path"] == "/"
    assert server.accepted == 2


def test_busy_pool_does_not_block_unrelated_request(local_providers):
    url, server = local_providers()
    # A streamed response occupies the single retained pool connection.
    with provider_http.get(url + "/large", timeout=2, stream=True) as slow:
        pool = ThreadPoolExecutor(max_workers=1)
        try:
            fast = pool.submit(provider_http.get, url + "/echo", timeout=2)
            assert fast.result(timeout=3).status_code == 200
            assert sum(len(c) for c in slow.iter_content(chunk_size=8192)) == 256 * 1024
        finally:
            # Release the occupied connection before joining the worker,
            # including on timeout if pool blocking ever regresses.
            slow.close()
            pool.shutdown(wait=True)
    assert server.accepted == 2


def test_request_options_post_and_redirect_behavior(local_providers):
    url, _ = local_providers()
    response = provider_http.get(
        url + "/redirect", timeout=(1, 2), allow_redirects=False
    )
    assert response.status_code == 302
    assert response.history == []
    response = provider_http.get(url + "/redirect", timeout=2, allow_redirects=True)
    assert response.status_code == 200
    assert len(response.history) == 1
    response = provider_http.post(
        url, timeout=2, allow_redirects=False, data={"host": "example.com"}
    )
    assert response.content == b"host=example.com"


def test_request_forwards_timeout_headers_and_streaming_and_detaches_adapter():
    with patch.object(requests.Session, "request", autospec=True) as send:
        send.return_value = object()
        result = provider_http.get(
            "https://example.com",
            timeout=(3, 5),
            allow_redirects=False,
            headers={"x-apikey": "test"},
            stream=True,
        )
    session, method, url = send.call_args.args
    assert method == "GET" and url == "https://example.com"
    assert send.call_args.kwargs == {
        "timeout": (3, 5),
        "allow_redirects": False,
        "headers": {"x-apikey": "test"},
        "stream": True,
    }
    assert result is send.return_value
    assert not session.adapters


def test_proxy_managers_are_reused_and_retries_not_added():
    adapter = provider_http._ProviderAdapter(
        pool_connections=4, pool_maxsize=2, pool_block=False, max_retries=0
    )
    try:
        with ThreadPoolExecutor(max_workers=8) as pool:
            managers = list(
                pool.map(
                    adapter.proxy_manager_for, ["http://proxy.example.com:8080"] * 24
                )
            )
        assert all(manager is managers[0] for manager in managers)
        assert adapter.max_retries.total == 0
    finally:
        adapter.close()


def test_provider_error_does_not_close_shared_transport():
    with (
        patch.object(provider_http._ADAPTER, "close") as close,
        patch.object(
            requests.Session, "request", autospec=True, side_effect=requests.Timeout
        ) as send,
    ):
        with pytest.raises(requests.Timeout):
            provider_http.get("https://example.com", timeout=1)
        close.assert_not_called()
        assert not send.call_args.args[0].adapters


def test_https_reuses_tls_connection_and_respects_ca_settings(
    local_providers, tmp_path, monkeypatch
):
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "local.test")])
    now = datetime.now(timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=1))
        .not_valid_after(now + timedelta(days=1))
        .add_extension(
            x509.SubjectAlternativeName(
                [x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]
            ),
            critical=False,
        )
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .sign(key, hashes.SHA256())
    )
    cert_path, key_path = tmp_path / "cert.pem", tmp_path / "key.pem"
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(cert_path, key_path)
    url, server = local_providers(context)

    monkeypatch.setenv("REQUESTS_CA_BUNDLE", str(cert_path))
    for _ in range(2):
        assert provider_http.get(url, timeout=2).status_code == 200
    assert server.accepted == 1

    # Switching trust settings must not reuse a connection authenticated
    # with the previous CA bundle.
    monkeypatch.setenv("REQUESTS_CA_BUNDLE", requests.certs.where())
    with pytest.raises(requests.exceptions.SSLError):
        provider_http.get(url, timeout=2)


def test_expired_parent_budget_never_contacts_provider():
    from services.common.deadline import deadline_scope

    with deadline_scope(0), patch.object(requests.Session, "request") as send:
        with pytest.raises(requests.Timeout):
            provider_http.get("https://example.com", timeout=15)
        send.assert_not_called()


def test_late_provider_body_is_closed_and_not_accepted():
    from unittest.mock import Mock

    from services.common.deadline import deadline_scope

    response = Mock()
    response.iter_content.return_value = iter([b"{}"])
    with deadline_scope(0):
        with pytest.raises(requests.Timeout):
            provider_http._read_bounded(response)
    response.close.assert_called_once()
