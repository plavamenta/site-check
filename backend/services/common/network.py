"""Shared public IP address policy for SiteCheck."""

import ipaddress


GLOBAL_IPV6_NETWORK = ipaddress.ip_network("2000::/3")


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
