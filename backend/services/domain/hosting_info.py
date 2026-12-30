from schemas.api import APIStatus as S
from services.common.outcomes import mark_failure, http_failure, json_object, optional_text, public_report

import os
import requests
from services.common.cancellation import AnalysisExecutor

from services.common import provider_http
from services.common.network import is_public_ip


IPINFO_URL = "https://api.ipinfo.io/lite"

MAX_IP_ADDRESSES = 8


def get_ip_details(address):

    result = {
        "ip": address,
        "provider": None,
        "asn": None,
        "network_domain": None,
        "country": None,
        "country_code": None,
        "continent": None,
        "error": None
    }

    if not is_public_ip(address):
        mark_failure(result, S.BLOCKED, "DESTINATION_BLOCKED", "Non-public IP address")
        return result

    token = os.getenv("IPINFO_TOKEN")

    if not token:
        mark_failure(result, S.UNAVAILABLE, "NOT_CONFIGURED", "IPinfo token not configured")
        return result

    try:

        response = provider_http.get(
            f"{IPINFO_URL}/{address}",
            headers={
                "Authorization": f"Bearer {token}"
            },
            timeout=8,
            allow_redirects=False
        )

        if response.status_code == 401:
            mark_failure(result, S.BLOCKED, "PROVIDER_ACCESS_DENIED", "Invalid IPinfo token")
            return result

        if response.status_code == 429:
            mark_failure(result, S.RATE_LIMITED, "PROVIDER_RATE_LIMIT", "IPinfo rate limit exceeded")
            return result

        if response.status_code != 200:
            mark_failure(result, http_failure(response.status_code), "PROVIDER_HTTP_ERROR", f"IPinfo returned HTTP {response.status_code}")
            return result

        data = json_object(response)

        result.update({
            "provider": optional_text(data.get("as_name")),
            "asn": optional_text(data.get("asn")),
            "network_domain": optional_text(data.get("as_domain")),
            "country": optional_text(data.get("country")),
            "country_code": optional_text(data.get("country_code")),
            "continent": optional_text(data.get("continent"))
        })

    except requests.RequestException:
        mark_failure(result, S.UNAVAILABLE, "PROVIDER_CONNECTION", "IPinfo connection failed")

    except ValueError:
        mark_failure(result, S.ERROR, "INVALID_PROVIDER_RESPONSE", "Invalid IPinfo response")

    return result


def get_unique_values(results, field):

    return sorted({
        item[field]
        for item in results
        if item.get(field)
    })


def get_hosting_info(addresses):

    # Remove duplicate IP addresses
    addresses = list(dict.fromkeys(addresses))

    selected = addresses[:MAX_IP_ADDRESSES]

    # Look up multiple IP addresses concurrently
    with AnalysisExecutor(max_workers=4) as executor:

        results = list(
            executor.map(get_ip_details, selected)
        )

    return {
        "providers": get_unique_values(
            results, "provider"
        ),

        "asns": get_unique_values(
            results, "asn"
        ),

        "countries": get_unique_values(
            results, "country"
        ),

        "networks": get_unique_values(
            results, "network_domain"
        ),

        "continents": get_unique_values(
            results, "continent"
        ),

        "total_ips": len(addresses),

        "checked_ips": len(results),

        "truncated": len(addresses) > len(selected),

        "ip_details": [public_report(item) for item in results],

        "source": "IPinfo Lite"
    }
