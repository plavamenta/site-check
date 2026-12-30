import dns.resolver
import dns.exception

from services.common.cancellation import AnalysisExecutor

from services.dns.resolver import (
    DNS_RESOLVERS,
    create_named_resolver,
    get_system_answers
)


def get_system_addresses(domain):
    try:
        answers = get_system_answers(domain)
        return list(dict.fromkeys(
            item[4][0]
            for item in answers
        ))
    except OSError:
        return []


def query_basic_record(domain, resolver_name, record_type):
    resolver = create_named_resolver(
        resolver_name,
        timeout=3,
        lifetime=5
    )

    try:
        answers = resolver.resolve(
            domain,
            record_type,
            search=False
        )

        return record_type, [
            answer.to_text()
            for answer in answers
        ], None

    except dns.resolver.NoAnswer:
        return record_type, [], None

    except dns.resolver.NXDOMAIN:
        return record_type, [], "NXDOMAIN"

    except dns.exception.Timeout:
        return record_type, [], "Timeout"

    except dns.exception.DNSException:
        return record_type, [], "DNS lookup failed"


def get_dns_info(domain, resolver_name="cloudflare"):
    if resolver_name not in DNS_RESOLVERS:
        raise ValueError("Unsupported DNS resolver")

    selected = DNS_RESOLVERS[resolver_name]

    records = {}
    errors = {}

    record_types = [
        "A", "AAAA", "MX", "NS",
        "TXT", "CNAME", "SOA"
    ]

    with AnalysisExecutor(max_workers=4) as executor:
        futures = [
            executor.submit(
                query_basic_record,
                domain,
                resolver_name,
                record_type
            )
            for record_type in record_types
        ]

        for future in futures:
            record_type, values, error = future.result()
            records[record_type] = values

            if error is not None:
                errors[record_type] = error

    ipv4 = records["A"]
    ipv6 = records["AAAA"]

    if resolver_name == "system":
        addresses = get_system_addresses(domain)

        if addresses:
            ipv4 = [ip for ip in addresses if ":" not in ip]
            ipv6 = [ip for ip in addresses if ":" in ip]

    return {
        "domain": domain,
        "ipv4": ipv4,
        "ipv6": ipv6,
        "dns_records": records,
        "dns_errors": errors,
        "resolver": resolver_name,
        "resolution_source": selected["name"],
        "resolver_address": selected["address"]
    }