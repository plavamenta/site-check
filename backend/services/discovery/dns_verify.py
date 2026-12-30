import dns.resolver
import dns.exception

from services.common.cancellation import AnalysisExecutor
from datetime import datetime, timezone

from services.dns.resolver import DNS_RESOLVERS, create_resolver
from services.common.network import is_public_ip
from services.discovery.cloud_storage import storage_alias_references


def observed_aliases(answers, record_type):
    """Only CNAME hops already followed in this A/AAAA response."""
    chain = getattr(getattr(answers, "chaining_result", None), "cnames", ())
    aliases = []
    for rrset in chain:
        for record in rrset:
            aliases.append({
                "record_type": record_type,
                "hostname": str(rrset.name).lower().rstrip("."),
                "target": str(record.target).lower().rstrip("."),
            })
    return aliases


def verify_subdomain(hostname):

    resolver = create_resolver(
        [
            DNS_RESOLVERS["cloudflare"]["address"],
            DNS_RESOLVERS["google"]["address"]
        ],
        timeout=2,
        lifetime=4
    )

    result = {
        "domain": hostname,
        "status": "Unverified",
        "ipv4": [],
        "ipv6": [],
        "dns_aliases": [],
        "errors": {},
        "verified_at": datetime.now(
            timezone.utc
        ).isoformat()
    }

    record_types = {
        "A": "ipv4",
        "AAAA": "ipv6"
    }

    nxdomain = False

    for record_type, field in record_types.items():

        try:

            answers = resolver.resolve(
                hostname,
                record_type,
                search=False
            )

            result[field] = [
                answer.to_text()
                for answer in answers
            ]

            result["dns_aliases"].extend(
                observed_aliases(answers, record_type)
            )

        except dns.resolver.NXDOMAIN:

            nxdomain = True

        except dns.resolver.NoAnswer:

            result[field] = []

        except dns.exception.Timeout:

            result["errors"][record_type] = (
                "Timeout"
            )

        except dns.exception.DNSException:

            result["errors"][record_type] = (
                "DNS lookup failed"
            )

    if result["ipv4"] or result["ipv6"]:

        result["status"] = "Resolved"

    elif result["errors"]:

        if all(
            error == "Timeout"
            for error in result["errors"].values()
        ):
            result["status"] = "Timeout"
        else:
            result["status"] = "Unknown"

    elif nxdomain:

        result["status"] = "NXDOMAIN"

    else:

        result["status"] = "No A/AAAA"

    result["public_addresses"] = [
        address
        for address in dict.fromkeys(result["ipv4"] + result["ipv6"])
        if is_public_ip(address)
    ]

    result["storage_references"] = storage_alias_references(result["dns_aliases"])

    return result


def verify_subdomains(hostnames):

    hostnames = list(dict.fromkeys(hostnames))

    with AnalysisExecutor(max_workers=5) as executor:

        results = list(
            executor.map(
                verify_subdomain,
                hostnames[:15]
            )
        )

    return {
        "total_checked": len(results),
        "results": results
    }
