import socket

import dns.resolver

from services.common.cancellation import check_cancelled


DNS_RESOLVERS = {
    "cloudflare": {
        "name": "Cloudflare",
        "address": "1.1.1.1"
    },
    "google": {
        "name": "Google",
        "address": "8.8.8.8"
    },
    "quad9": {
        "name": "Quad9",
        "address": "9.9.9.9"
    },
    "opendns": {
        "name": "OpenDNS",
        "address": "208.67.222.222"
    },
    "system": {
        "name": "System DNS",
        "address": None
    }
}


DNS_SERVERS = {
    resolver["name"]: resolver["address"]
    for resolver in DNS_RESOLVERS.values()
    if resolver["address"] is not None
}


def create_resolver(nameservers=None, *, timeout=2, lifetime=5):
    """Create an independent DNS resolver with the requested settings."""
    check_cancelled()
    resolver = dns.resolver.Resolver(configure=nameservers is None)

    if nameservers is not None:
        resolver.nameservers = list(nameservers)

    resolver.timeout = timeout
    resolver.lifetime = lifetime

    return resolver


def create_named_resolver(resolver_name, *, timeout=2, lifetime=5):
    selected = DNS_RESOLVERS[resolver_name]
    nameservers = None if selected["address"] is None else [selected["address"]]

    return create_resolver(
        nameservers,
        timeout=timeout,
        lifetime=lifetime
    )


def get_system_answers(domain):
    check_cancelled()
    return socket.getaddrinfo(
        domain,
        443,
        family=socket.AF_UNSPEC,
        type=socket.SOCK_STREAM
    )
