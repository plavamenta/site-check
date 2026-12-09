
import dns.resolver
import dns.exception

from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone

from services.dns.dns_info import DNS_RESOLVERS


RECORD_TYPES = [
    "A",
    "AAAA",
    "MX",
    "NS",
    "TXT",
    "CNAME",
    "CAA",
    "SOA"
]


def query_record(domain, resolver_name, record_type):

    selected = DNS_RESOLVERS[resolver_name]

    result = {
        "type": record_type,
        "name": domain,
        "values": [],
        "ttl": None,
        "status": None,
        "error": None
    }

    try:

        if resolver_name == "system":

            resolver = dns.resolver.Resolver(
                configure=True
            )

        else:

            resolver = dns.resolver.Resolver(
                configure=False
            )

            resolver.nameservers = [
                selected["address"]
            ]

        resolver.timeout = 2
        resolver.lifetime = 5

        answers = resolver.resolve(
            domain,
            record_type,
            search=False
        )

        result["values"] = [
            answer.to_text()
            for answer in answers
        ]

        if answers.rrset is not None:

            result["ttl"] = answers.rrset.ttl

            result["name"] = (
                answers.rrset.name.to_text()
            )

        result["status"] = "Resolved"

    except dns.resolver.NoAnswer:

        result["status"] = "No records"

    except dns.resolver.NXDOMAIN:

        result["status"] = "NXDOMAIN"

    except dns.exception.Timeout:

        result["status"] = "Timeout"

        result["error"] = "DNS request timed out"

    except dns.exception.DNSException:

        result["status"] = "Failed"

        result["error"] = "DNS lookup failed"

    return result


def get_detailed_dns_records(
    domain,
    resolver_name="cloudflare"
):

    if resolver_name not in DNS_RESOLVERS:

        raise ValueError(
            "Unsupported DNS resolver"
        )

    selected = DNS_RESOLVERS[resolver_name]

    with ThreadPoolExecutor(max_workers=4) as executor:

        records = list(
            executor.map(
                lambda record_type: query_record(
                    domain,
                    resolver_name,
                    record_type
                ),
                RECORD_TYPES
            )
        )

    return {
        "domain": domain,

        "resolver": resolver_name,

        "resolver_name": selected["name"],

        "resolver_address": selected["address"],

        "queried_at": datetime.now(
            timezone.utc
        ).isoformat(),

        "records": records
    }
