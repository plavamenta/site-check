
import os
import requests

from pathlib import Path
from dotenv import load_dotenv
from concurrent.futures import ThreadPoolExecutor

from services.domain.ssl_info import is_public_ip


load_dotenv(
    Path(__file__).resolve().parent.parent / ".env"
)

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
        result["error"] = "Non-public IP address"
        return result

    token = os.getenv("IPINFO_TOKEN")

    if not token:
        result["error"] = "IPinfo token not configured"
        return result

    try:

        response = requests.get(
            f"{IPINFO_URL}/{address}",
            headers={
                "Authorization": f"Bearer {token}"
            },
            timeout=8,
            allow_redirects=False
        )

        if response.status_code == 401:
            result["error"] = "Invalid IPinfo token"
            return result

        if response.status_code == 429:
            result["error"] = "IPinfo rate limit exceeded"
            return result

        if response.status_code != 200:
            result["error"] = (
                f"IPinfo returned HTTP "
                f"{response.status_code}"
            )
            return result

        data = response.json()

        result.update({
            "provider": data.get("as_name"),
            "asn": data.get("asn"),
            "network_domain": data.get("as_domain"),
            "country": data.get("country"),
            "country_code": data.get("country_code"),
            "continent": data.get("continent")
        })

    except requests.RequestException:
        result["error"] = "IPinfo connection failed"

    except ValueError:
        result["error"] = "Invalid IPinfo response"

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
    with ThreadPoolExecutor(max_workers=4) as executor:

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

        "ip_details": results,

        "source": "IPinfo Lite"
    }
