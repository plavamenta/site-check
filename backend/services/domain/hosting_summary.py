"""Aggregate shared IPinfo observations for Domain Intelligence."""

from services.common.cancellation import AnalysisExecutor
from services.common.ipinfo import get_ip_details

MAX_IP_ADDRESSES = 8


def domain_details(report, address):
    return {
        "ip": address,
        **{
            key: report[key]
            for key in (
                "provider",
                "asn",
                "network_domain",
                "country",
                "country_code",
                "continent",
                "error",
            )
        },
    }


def get_unique_values(results, field):

    return sorted({item[field] for item in results if item.get(field)})


def get_hosting_info(addresses):

    # Remove duplicate IP addresses
    addresses = list(dict.fromkeys(addresses))

    selected = addresses[:MAX_IP_ADDRESSES]

    # Look up multiple IP addresses concurrently
    with AnalysisExecutor(max_workers=4) as executor:
        results = list(executor.map(get_ip_details, selected))

    return {
        "providers": get_unique_values(results, "provider"),
        "asns": get_unique_values(results, "asn"),
        "countries": get_unique_values(results, "country"),
        "networks": get_unique_values(results, "network_domain"),
        "continents": get_unique_values(results, "continent"),
        "total_ips": len(addresses),
        "checked_ips": len(results),
        "truncated": len(addresses) > len(selected),
        "ip_details": [
            domain_details(item, address) for item, address in zip(results, selected)
        ],
        "source": "IPinfo Lite",
    }
