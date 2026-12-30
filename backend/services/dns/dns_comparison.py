import dns.resolver
import dns.exception
import socket
import time
from datetime import datetime, timezone

from services.common.cancellation import AnalysisExecutor

from services.common.ttl_cache import TTLCache


from services.dns.resolver import (
    DNS_SERVERS,
    create_resolver,
    get_system_answers
)


def create_comparison_cache():
    return TTLCache(
        ttl=30,
        max_entries=128,
        cacheable=lambda result: bool(
            result["resolvers"]
            and (result["unique_ipv4"] or result["unique_ipv6"])
            and all(not resolver["errors"] for resolver in result["resolvers"])
        ),
    )


_comparison_cache = create_comparison_cache()


def query_resolver(domain, name, server):

    start = time.perf_counter()

    resolver = create_resolver([server], timeout=2, lifetime=5)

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

        answers = get_system_answers(domain)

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

        # getaddrinfo's EAI_NONAME/EAI_NODATA is a negative result, not
        # a confirmed NXDOMAIN. Preserve that distinction.
        if error.errno in {socket.EAI_NONAME, getattr(socket, "EAI_NODATA", socket.EAI_NONAME)}:
            result["errors"]["system"] = "No address"
        else:
            result["errors"]["system"] = "System DNS lookup failed"

    result["response_time"] = round(
        (time.perf_counter() - start) * 1000,
        2
    )

    return result


def _compare_dns_resolvers(domain):

    with AnalysisExecutor(max_workers=5) as executor:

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
        "checked_at": datetime.now(timezone.utc).isoformat(),
        "resolvers": results,
        "unique_ipv4": unique_ipv4,
        "unique_ipv6": unique_ipv6,
        "different_responses": (
            len(address_sets) > 1
            if len(successful) >= 2
            else None
        )
    }


def compare_dns_resolvers(domain):
    return _comparison_cache.get_or_fetch(domain, lambda: _compare_dns_resolvers(domain))
