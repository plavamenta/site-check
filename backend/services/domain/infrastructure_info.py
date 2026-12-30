import ipaddress

from services.common.cancellation import AnalysisExecutor
from services.common.network import is_public_ip
from services.dns.dns_comparison import compare_dns_resolvers
from services.domain.hosting_summary import get_hosting_info
from services.domain.ssl_info import get_ssl_info

MAX_ANALYZED_IPS = 8


def analyze_tls(domain, address):
    return get_ssl_info(domain, [address])


def collect_ip_sources(resolvers):
    ip_sources = {}

    for resolver in resolvers:
        for address in resolver["ipv4"] + resolver["ipv6"]:
            try:
                normalized = str(ipaddress.ip_address(address))
            except ValueError:
                continue

            sources = ip_sources.setdefault(normalized, [])
            source = resolver["resolver"]

            if source not in sources:
                sources.append(source)

    return ip_sources


def prioritize_addresses(resolvers, public_addresses, ip_sources):
    prioritized = []

    # Preserve resolver order and the selection of its first public address.
    for resolver in resolvers:
        for address in public_addresses:
            if resolver["resolver"] in ip_sources[address]:
                if address not in prioritized:
                    prioritized.append(address)
                break

    return list(dict.fromkeys(prioritized + public_addresses))


def build_endpoints(ip_sources, tls_by_ip, hosting_by_ip):
    endpoints = []

    for address, sources in ip_sources.items():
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
            "ip_version": ipaddress.ip_address(address).version,
            "sources": sources,
            "hosting": hosting_by_ip.get(address),
            "ssl": tls
        })

    return endpoints


def summarize_tls(endpoints):
    statuses = {
        "valid": "Valid",
        "invalid": "Invalid",
        "unavailable": "Unavailable",
        "blocked": "Blocked",
        "not_checked": "Not checked"
    }

    return {
        key: sum(item["ssl"]["status"] == status for item in endpoints)
        for key, status in statuses.items()
    }


def get_infrastructure_info(domain):
    dns_comparison = compare_dns_resolvers(domain)
    resolvers = dns_comparison["resolvers"]
    ip_sources = collect_ip_sources(resolvers)
    addresses = list(ip_sources)

    ipv4 = [
        address for address in addresses
        if ipaddress.ip_address(address).version == 4
    ]
    ipv6 = [
        address for address in addresses
        if ipaddress.ip_address(address).version == 6
    ]
    public_addresses = [address for address in addresses if is_public_ip(address)]

    prioritized = prioritize_addresses(resolvers, public_addresses, ip_sources)
    selected = prioritized[:MAX_ANALYZED_IPS]

    with (
        AnalysisExecutor(max_workers=1) as hosting_executor,
        AnalysisExecutor(max_workers=4) as tls_executor
    ):
        hosting_future = hosting_executor.submit(
            get_hosting_info,
            selected
        )

        tls_futures = [
            tls_executor.submit(analyze_tls, domain, address)
            for address in selected
        ]

        hosting = hosting_future.result()

        tls_results = [
             future.result()
            for future in tls_futures
        ]

    tls_by_ip = dict(zip(selected, tls_results))
    hosting_by_ip = {
        item["ip"]: item
        for item in hosting["ip_details"]
    }

    endpoints = build_endpoints(ip_sources, tls_by_ip, hosting_by_ip)

    return {
        "ipv4": ipv4,
        "ipv6": ipv6,
        "public_addresses": public_addresses,
        "endpoints": endpoints,
        "hosting": hosting,
        "dns_comparison": dns_comparison,
        "tls_summary": summarize_tls(endpoints),
        "total_ips": len(addresses),
        "analyzed_ips": len(selected),
        "analysis_limit": MAX_ANALYZED_IPS,
        "truncated": len(public_addresses) > MAX_ANALYZED_IPS
    }
