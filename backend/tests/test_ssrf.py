"""Destinations SiteCheck must never reach, however they are written."""

import ast
import socket
from pathlib import Path
from unittest.mock import patch

import pytest

from services.common.http_client import (
    PublicHTTPConnection,
    PublicHTTPSConnection,
    resolve_public_addresses,
)
from services.common.network import DestinationBlocked, classify_ip, connect_public
from services.common.web_target import validate_destination

BACKEND = Path(__file__).resolve().parents[1]

NON_PUBLIC = [
    "127.0.0.1",
    "127.255.255.254",
    "0.0.0.0",
    "10.0.0.1",
    "172.16.0.1",
    "172.31.255.255",
    "192.168.1.1",
    "169.254.169.254",
    "100.64.0.1",
    "100.100.100.200",
    "168.63.129.16",
    "198.18.0.1",
    "224.0.0.1",
    "240.0.0.1",
    "255.255.255.255",
    "::",
    "::1",
    "::ffff:127.0.0.1",
    "::ffff:8.8.8.8",
    "fe80::1",
    "fc00::1",
    "fd00:ec2::254",
    "ff02::1",
    "64:ff9b::7f00:1",
    "2002:7f00:1::1",
    "2001:db8::1",
    "::127.0.0.1",
]


def answers(*addresses):
    return [
        (
            socket.AF_INET6 if ":" in ip else socket.AF_INET,
            socket.SOCK_STREAM,
            6,
            "",
            (ip, 443),
        )
        for ip in addresses
    ]


@pytest.fixture
def no_network():
    with patch(
        "socket.create_connection", side_effect=AssertionError("Unexpected connection")
    ) as connect:
        yield connect


@pytest.mark.parametrize("address", NON_PUBLIC)
def test_non_public_address_is_refused_at_every_layer(address, no_network):
    assert classify_ip(address) != "Public"
    host = f"[{address}]" if ":" in address else address
    with pytest.raises(DestinationBlocked):
        validate_destination(f"https://{host}/")
    with patch("socket.getaddrinfo", return_value=answers(address)):
        with pytest.raises(DestinationBlocked):
            resolve_public_addresses("attacker.example")
    with pytest.raises(DestinationBlocked):
        connect_public(address, 443, 1)
    no_network.assert_not_called()


def test_one_private_answer_blocks_the_whole_name():
    with patch("socket.getaddrinfo", return_value=answers("8.8.8.8", "127.0.0.1")):
        with pytest.raises(DestinationBlocked):
            resolve_public_addresses("attacker.example")


@pytest.mark.parametrize(
    "name", ["localhost", "2130706433", "0x7f000001", "127.1", "0177.0.0.1"]
)
def test_alternative_spellings_of_loopback_are_refused(name):
    # Real system resolver: these never leave the machine.
    try:
        resolve_public_addresses(name)
    except (DestinationBlocked, socket.gaierror):
        return
    pytest.fail(f"{name} was accepted")


@pytest.mark.parametrize(
    "url",
    [
        "file:///etc/passwd",
        "gopher://example.com/",
        "ftp://example.com/",
        "https://user:password@example.com/",
        "https://example.com@127.0.0.1/",
        "https://example.com:22/",
        "http://example.com:6379/",
        "https:///path",
        "https://example.com\\@127.0.0.1/",
        "https://example.com/\r\nHost: localhost",
    ],
)
def test_unsafe_urls_are_refused(url):
    with pytest.raises(ValueError):
        validate_destination(url)


@pytest.mark.parametrize("cls", [PublicHTTPConnection, PublicHTTPSConnection])
def test_pinned_connections_refuse_a_private_or_unresolved_address(cls, no_network):
    for address in ("127.0.0.1", "192.168.0.10", "localhost", "internal.example"):
        with pytest.raises(DestinationBlocked):
            cls("example.com", address).connect()
    no_network.assert_not_called()


def test_dns_rebinding_cannot_change_the_address_after_validation():
    lookups = iter([answers("8.8.8.8"), answers("127.0.0.1")])
    with patch("socket.getaddrinfo", side_effect=lambda *a, **k: next(lookups)):
        address = resolve_public_addresses("rebind.example")[0]
        with patch("socket.create_connection") as connect:
            PublicHTTPConnection("rebind.example", address).connect()
    assert connect.call_args.args[0] == ("8.8.8.8", 80)


def test_every_socket_is_opened_through_the_shared_function():
    """A new client that dials directly would skip the address check."""
    offenders = []
    for source in (BACKEND / "services").rglob("*.py"):
        if source.name == "network.py" and source.parent.name == "common":
            continue
        for node in ast.walk(ast.parse(source.read_text(encoding="utf-8"))):
            if (
                isinstance(node, ast.Attribute)
                and isinstance(node.value, ast.Name)
                and node.value.id == "socket"
                and node.attr in {"create_connection", "socket"}
            ):
                offenders.append(f"{source.name}:{node.lineno}")
    assert not offenders
