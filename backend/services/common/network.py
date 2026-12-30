"""Shared public IP address policy for SiteCheck."""

import ipaddress
import socket

GLOBAL_IPV6_NETWORK = ipaddress.ip_network("2000::/3")
# Every client that follows redirects on an analyzed site stops here.
MAX_REDIRECTS = 10
# Cloud platform endpoints that use otherwise public address space.
PLATFORM_ADDRESSES = {ipaddress.ip_address("168.63.129.16")}


class DestinationBlocked(ValueError):
    def __init__(self, reason, address=None):

        super().__init__(reason)

        self.reason = reason
        self.address = address


def classify_ip(address):
    """Return the address category; invalid input raises ValueError."""
    ip = ipaddress.ip_address(address)

    if isinstance(ip, ipaddress.IPv6Address):
        # Keep the stricter policy of the original is_public_ip.
        # Do not normalize mapped addresses into permitted IPv4 addresses.
        if ip.ipv4_mapped is not None:
            return "IPv4-mapped IPv6 address"

        if ip.sixtofour or ip.teredo:
            return "Transition address"

        if ip not in GLOBAL_IPV6_NETWORK:
            return "Non-public IPv6 address"

    if ip in PLATFORM_ADDRESSES:
        return "Cloud platform address"

    if ip.is_loopback:
        return "Loopback"

    if ip.is_link_local:
        return "Link-local"

    if ip.is_multicast:
        return "Multicast"

    if ip.is_unspecified:
        return "Unspecified"

    if ip.is_private:
        return "Private / non-public"

    if ip.is_reserved:
        return "Reserved"

    if not ip.is_global:
        return "Non-public"

    return "Public"


def is_public_ip(address):
    """Return False for invalid or disallowed IP addresses."""
    try:
        return classify_ip(address) == "Public"
    except ValueError:
        return False


def connect_public(address, port, timeout):
    """The only way to open a socket to an analyzed destination.

    The address must be an IP literal, so nothing is resolved again between
    validation and connection (DNS rebinding), and it must be public even if
    the caller forgot to check it.
    """
    try:
        category = classify_ip(address)
    except ValueError:
        raise DestinationBlocked(
            "Destination was not resolved to an IP address"
        ) from None
    if category != "Public":
        raise DestinationBlocked(f"Blocked destination: {category}", address)
    return socket.create_connection((address, port), timeout=timeout)
