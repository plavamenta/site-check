"""Phase 3 offline regressions for common URL policy and absolute network budgets."""

import socket
from threading import Event, Thread
from time import monotonic
from unittest.mock import patch

import pytest

from routers import reputation
from services.client_side import document_client
from services.common import deadline, http_client
from services.common.network import DestinationBlocked
from services.common.redirects import RedirectLimit, RedirectLoop, RedirectTrail
from services.common.web_target import (
    normalize_same_host,
    normalize_url,
    resolve_location,
    validate_provider_page_url,
)
from services.discovery import content_discovery


@pytest.mark.parametrize(
    "url",
    [
        " https://example.com/",
        "https://example.com/ space",
        "https://example.com/č",
        "https://example.com/bad%xx",
        "https://example.com//other",
        "https://example.com:/",
        "https://example.com:bad/",
        "https://example.com/" + "x" * 2048,
        "https://example.com/\tfoo",
    ],
)
def test_shared_destination_rejects_malformed_url_before_dns(url):
    with patch.object(http_client, "resolve_public_addresses") as resolve:
        with pytest.raises(DestinationBlocked):
            with http_client.open_response(url):
                pytest.fail("Unexpected network access")
        resolve.assert_not_called()


@pytest.mark.parametrize(
    "location", [" /next", "/next ", "/next\n", "/č", "/bad\\path"]
)
def test_redirect_location_is_validated_before_urljoin(location):
    with pytest.raises(ValueError):
        resolve_location("https://example.com/", location)


def test_same_host_and_cross_host_policies_are_not_merged():
    assert (
        normalize_url("https://www.example.com:8443/path")
        == "https://www.example.com:8443/path"
    )
    with pytest.raises(DestinationBlocked):
        normalize_same_host("example.com", "https://www.example.com:8443/path")
    assert (
        document_client.normalize_target("example.com", "http://example.com/a")
        == "http://example.com/a"
    )
    with pytest.raises(content_discovery.ContentUnavailable):
        content_discovery.normalize_target("example.com", "http://example.com/a")


def test_shared_redirect_trail_rejects_canonical_loop_and_limit():
    start = normalize_url("https://EXAMPLE.COM:443/#fragment")
    trail = RedirectTrail(start, max_redirects=2)
    assert trail.follow("/first", normalize_url) == "https://example.com/first"
    with pytest.raises(RedirectLoop):
        trail.follow("https://example.com:443/#other", normalize_url)
    assert trail.follow("/second", normalize_url) == "https://example.com/second"
    with pytest.raises(RedirectLimit):
        trail.follow("/third", normalize_url)
    assert trail.count == 2


def test_nested_deadlines_never_extend_parent():
    with patch.object(deadline, "monotonic", return_value=100) as clock:
        with deadline.deadline_scope(10):
            clock.return_value = 103
            with deadline.deadline_scope(100):
                assert deadline.remaining() == 7
            with deadline.deadline_scope(2):
                assert deadline.remaining() == 2
            assert deadline.remaining() == 7
            clock.return_value = 110
            with pytest.raises(deadline.DeadlineExceeded):
                deadline.remaining()
    assert deadline.current_deadline() is None


def test_dns_wait_is_bounded_and_expired_answer_not_used():
    release = Event()
    entered = Event()

    def blocked_lookup(*args, **kwargs):
        entered.set()
        release.wait(2)
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("8.8.8.8", 80))]

    started = monotonic()
    try:
        with (
            patch.object(socket, "getaddrinfo", side_effect=blocked_lookup),
            patch.object(http_client, "connect_public") as connect,
        ):
            with deadline.deadline_scope(0.08):
                with pytest.raises(deadline.DeadlineExceeded):
                    with http_client.open_response("http://example.com/"):
                        pytest.fail("Unexpected response")
            assert entered.is_set()
            assert monotonic() - started < 0.8
            connect.assert_not_called()
    finally:
        release.set()


@pytest.mark.parametrize("phase", ["headers", "body"])
def test_slow_drip_cannot_restart_absolute_deadline(phase):
    # A socketpair is local and does not make a connection to a target. Only
    # the already validated transport factory is replaced in this test.
    client, server = socket.socketpair()
    finished = Event()

    def drip():
        try:
            request = b""
            while b"\r\n\r\n" not in request:
                part = server.recv(4096)
                if not part:
                    return
                request += part
            if phase == "headers":
                server.sendall(b"HTTP/1.1 200 OK\r\nX-Slow: ")
            else:
                server.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 1000\r\n\r\n")
            for _ in range(100):
                if finished.wait(0.02):
                    break
                server.sendall(b"x")
        except OSError:
            pass
        finally:
            server.close()

    worker = Thread(target=drip, daemon=True)
    worker.start()
    started = monotonic()
    try:
        with (
            patch.object(
                http_client, "resolve_public_addresses", return_value=["8.8.8.8"]
            ),
            patch.object(http_client, "connect_public", return_value=client) as connect,
        ):
            with deadline.deadline_scope(0.18):
                with pytest.raises(deadline.DeadlineExceeded):
                    with http_client.open_response("http://example.com/") as (
                        response,
                        _,
                    ):
                        response.read(1000)
            assert monotonic() - started < 0.9
            connect.assert_called_once()
    finally:
        finished.set()
        client.close()
        worker.join(timeout=2)


def test_virustotal_valid_explicit_default_port_and_no_extra_fetch():
    url = "https://example.com:443/products"
    assert validate_provider_page_url("example.com", url) == url
    with patch.object(
        reputation, "get_virustotal_reputation", return_value={"status": "no_data"}
    ) as provider:
        report = reputation.virustotal_reputation("example.com", url)
    assert report["status"] == "no_data"
    provider.assert_called_once_with(url, "url", refresh=False)
