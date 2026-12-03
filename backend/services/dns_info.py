import dns.resolver
import dns.exception
import socket


def get_dns_info(domain):

    resolver = dns.resolver.Resolver(configure=False)
    resolver.nameservers = ["1.1.1.1", "8.8.8.8"]
    resolver.timeout = 2
    resolver.lifetime = 4

    records = {}
    errors = {}

    record_types = [
        "A",
        "AAAA",
        "MX",
        "NS",
        "TXT",
        "CNAME",
        "SOA"
    ]

    for record_type in record_types:

        try:
            answers = resolver.resolve(
                domain,
                record_type,
                search=False
            )

            records[record_type] = [
                answer.to_text()
                for answer in answers
            ]

        except dns.resolver.NoAnswer:
            records[record_type] = []

        except dns.resolver.NXDOMAIN:
            raise ValueError("Domain does not exist")

        except dns.exception.DNSException:
            records[record_type] = []
            errors[record_type] = "DNS lookup failed"

    return {
        "domain": domain,
        "ipv4": records["A"],
        "ipv6": records["AAAA"],
        "dns_records": records,
        "dns_errors": errors
    }

def get_system_addresses(domain):

    try:

        results = socket.getaddrinfo(
            domain,
            443,
            family=socket.AF_UNSPEC,
            type=socket.SOCK_STREAM
        )

        addresses = [
            item[4][0]
            for item in results
        ]

        return list(dict.fromkeys(addresses))

    except OSError:

        return []
