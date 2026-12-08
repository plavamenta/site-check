
import dns.resolver
import dns.exception
import socket
import time

from concurrent.futures import ThreadPoolExecutor


DNS_SERVERS = {
    "Cloudflare": "1.1.1.1",
    "Google": "8.8.8.8",
    "Quad9": "9.9.9.9",
    "OpenDNS": "208.67.222.222"
}


def query_resolver(domain, name, server):

    start = time.perf_counter()

    resolver = dns.resolver.Resolver(
        configure=False
    )

    resolver.nameservers = [server]
    resolver.timeout = 2
    resolver.lifetime = 5

    result = {
        "resolver": name,
        "server": server,
        "ipv4": [],
        "ipv6": [],
        "errors": {},
        "response_time": None
    }

    record_types = {
        "A": "ipv4",
        "AAAA": "ipv6"
    }

    for record_type, field in record_types.items():

        try:

            answers = resolver.resolve(
                domain,
                record_type,
                search=False
            )

            result[field] = sorted({
                answer.to_text()
                for answer in answers
            })

        except dns.resolver.NoAnswer:
            result[field] = []

        except dns.resolver.NXDOMAIN:
            result["errors"][record_type] = "NXDOMAIN"

        except dns.exception.Timeout:
            result["errors"][record_type] = "Timeout"

        except dns.exception.DNSException:
            result["errors"][record_type] = (
                "DNS lookup failed"
            )

    result["response_time"] = round(
        (time.perf_counter() - start) * 1000,
        2
    )

    return result


def query_system_resolver(domain):

    start = time.perf_counter()

    result = {
        "resolver": "System DNS",
        "server": "System resolver",
        "ipv4": [],
        "ipv6": [],
        "errors": {},
        "response_time": None
    }

    try:

        answers = socket.getaddrinfo(
            domain,
            443,
            family=socket.AF_UNSPEC,
            type=socket.SOCK_STREAM
        )

        result["ipv4"] = sorted({
            item[4][0]
            for item in answers
            if item[0] == socket.AF_INET
        })

        result["ipv6"] = sorted({
            item[4][0]
            for item in answers
            if item[0] == socket.AF_INET6
        })

    except socket.gaierror as error:

        result["errors"]["system"] = str(error)

    result["response_time"] = round(
        (time.perf_counter() - start) * 1000,
        2
    )

    return result


def compare_dns_resolvers(domain):

    with ThreadPoolExecutor(max_workers=5) as executor:

        futures = [
            executor.submit(
                query_resolver,
                domain,
                name,
                server
            )
            for name, server in DNS_SERVERS.items()
        ]

        futures.append(
            executor.submit(
                query_system_resolver,
                domain
            )
        )

        results = [
            future.result()
            for future in futures
        ]

    unique_ipv4 = sorted({
        ip
        for result in results
        for ip in result["ipv4"]
    })

    unique_ipv6 = sorted({
        ip
        for result in results
        for ip in result["ipv6"]
    })

    successful = [
        result for result in results
        if not result["errors"]
    ]

    address_sets = {
        (
            tuple(result["ipv4"]),
            tuple(result["ipv6"])
        )
        for result in successful
    }

    return {
        "domain": domain,
        "resolvers": results,
        "unique_ipv4": unique_ipv4,
        "unique_ipv6": unique_ipv6,
        "different_responses": (
            len(address_sets) > 1
            if len(successful) >= 2
            else None
        )
    }
