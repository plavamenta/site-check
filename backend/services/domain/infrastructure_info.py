
import ipaddress

from concurrent.futures import ThreadPoolExecutor

from services.dns.dns_comparison import compare_dns_resolvers
from services.domain.ssl_info import get_ssl_info, is_public_ip
from services.domain.hosting_info import get_hosting_info


MAX_ANALYZED_IPS = 8


def analyze_tls(domain, address):

    result = get_ssl_info(
        domain,
        [address]
    )

    return result


def get_infrastructure_info(domain):

    # Query all DNS resolvers

    dns_comparison = compare_dns_resolvers(domain)

    # Map every IP address to its discovery sources

    ip_sources = {}

    for resolver in dns_comparison["resolvers"]:

        addresses = (
            resolver["ipv4"] +
            resolver["ipv6"]
        )

        for address in addresses:

            try:

                normalized = str(
                    ipaddress.ip_address(address)
                )

            except ValueError:
                continue

            if normalized not in ip_sources:
                ip_sources[normalized] = []

            source = resolver["resolver"]

            if source not in ip_sources[normalized]:
                ip_sources[normalized].append(source)

    # All discovered addresses

    addresses = list(ip_sources.keys())

    ipv4 = [
        address for address in addresses
        if ipaddress.ip_address(address).version == 4
    ]

    ipv6 = [
        address for address in addresses
        if ipaddress.ip_address(address).version == 6
    ]

    # Only public IP addresses can be analyzed

    public_addresses = [
        address for address in addresses
        if is_public_ip(address)
    ]

    # Prioritize at least one address per resolver

    prioritized = []

    for resolver in dns_comparison["resolvers"]:

        for address in public_addresses:

            if resolver["resolver"] in ip_sources[address]:

                if address not in prioritized:
                    prioritized.append(address)

                break

    prioritized = list(dict.fromkeys(
        prioritized + public_addresses
    ))

    selected = prioritized[:MAX_ANALYZED_IPS]

    # Hosting and ASN information

    hosting = get_hosting_info(selected)

    # Individual TLS checks

    with ThreadPoolExecutor(max_workers=4) as executor:

        tls_results = list(
            executor.map(
                lambda ip: analyze_tls(domain, ip),
                selected
            )
        )

    tls_by_ip = dict(
        zip(selected, tls_results)
    )

    hosting_by_ip = {
        item["ip"]: item
        for item in hosting["ip_details"]
    }

    endpoints = []

    for address in addresses:

        tls = tls_by_ip.get(address)

        if tls is None:

            if not is_public_ip(address):

                tls = {
                    "status": "Blocked",
                    "valid": None,
                    "error": "Non-public IP address"
                }

            else:

                tls = {
                    "status": "Not checked",
                    "valid": None,
                    "error": None
                }

        endpoints.append({
            "ip": address,

            "ip_version": ipaddress.ip_address(
                address
            ).version,

            "sources": ip_sources[address],

            "hosting": hosting_by_ip.get(address),

            "ssl": tls
        })

    tls_summary = {
        "valid": sum(
            item["ssl"]["status"] == "Valid"
            for item in endpoints
        ),

        "invalid": sum(
            item["ssl"]["status"] == "Invalid"
            for item in endpoints
        ),

        "unavailable": sum(
            item["ssl"]["status"] == "Unavailable"
            for item in endpoints
        ),

        "blocked": sum(
            item["ssl"]["status"] == "Blocked"
            for item in endpoints
        ),

        "not_checked": sum(
            item["ssl"]["status"] == "Not checked"
            for item in endpoints
        )
    }

    return {
        "ipv4": ipv4,

        "ipv6": ipv6,

        "public_addresses": public_addresses,

        "endpoints": endpoints,

        "hosting": hosting,

        "dns_comparison": dns_comparison,

        "tls_summary": tls_summary,

        "total_ips": len(addresses),

        "analyzed_ips": len(selected),

        "analysis_limit": MAX_ANALYZED_IPS,

        "truncated": (
            len(public_addresses) >
            MAX_ANALYZED_IPS
        )
    }
