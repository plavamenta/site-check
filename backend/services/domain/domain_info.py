from services.common.outcomes import json_object, array_value, object_value, optional_text, text_array, ProviderPayloadError
import requests
import tldextract
from services.common import provider_http
from services.domain.whois_info import get_rs_whois_info
from services.common.ttl_cache import TTLCache

from services.domain.registration_utils import (
    empty_registration,
    calculate_domain_age as calculate_age
)


IANA_RDAP_URL = "https://data.iana.org/rdap/dns.json"

extract_domain = tldextract.TLDExtract(
    suffix_list_urls=()
)


RDAP_SERVICES_CACHE = TTLCache(
    ttl=24 * 3600, max_entries=1, cacheable=lambda services: bool(services),
    mark_cached=False,
)


def get_rdap_services():
    return RDAP_SERVICES_CACHE.get_or_fetch("iana-rdap", _fetch_rdap_services)


def _fetch_rdap_services():

    response = provider_http.get(
        IANA_RDAP_URL,
        timeout=10,
        allow_redirects=False
    )

    if response.status_code != 200:
        raise ValueError("IANA registry unavailable")

    services = json_object(response).get("services")
    if not isinstance(services, list) or not services:
        raise ValueError("IANA registry returned no services")
    for row in services:
        if not isinstance(row, list) or len(row) != 2:
            raise ProviderPayloadError("Invalid registry service")
        text_array(row[0])
        text_array(row[1])
    return services


def get_rdap_server(domain):

    tld = domain.split(".")[-1]

    for extensions, servers in get_rdap_services():

        if tld in extensions:

            for server in servers:

                if server.startswith("https://"):
                    return server.rstrip("/")

    return None


def get_event(data, action):

    for event in array_value(data.get("events", [])):
        object_value(event)

        if event.get("eventAction") == action:
            return optional_text(event.get("eventDate"))

    return None


def get_registrar(data):

    for entity in array_value(data.get("entities", [])):
        object_value(entity)

        if "registrar" not in text_array(entity.get("roles", [])):
            continue

        vcard = array_value(entity.get("vcardArray", []))

        if len(vcard) >= 2:

            for field in array_value(vcard[1]):
                array_value(field)

                if len(field) >= 4 and field[0] == "fn":
                    return optional_text(field[3])

    return None


def calculate_domain_age(registration_date):
    return calculate_age(registration_date, normalize_z=True)


def get_rdap_domain_info(hostname):

    extracted = extract_domain(hostname)

    domain = extracted.top_domain_under_public_suffix

    result = {
        **empty_registration(domain or None),
        "error": None
    }

    try:

        if not domain:
            raise ValueError("Unknown registered domain")

        server = get_rdap_server(domain)

        if not server:
            raise ValueError("RDAP is unavailable for this TLD")

        result["rdap_server"] = server

        response = provider_http.get(
            f"{server}/domain/{domain}",
            headers={
                "Accept": "application/rdap+json"
            },
            timeout=10,
            allow_redirects=False
        )

        if response.status_code == 404:
            raise ValueError("Domain registration not found")

        if response.status_code == 429:
            raise ValueError("RDAP rate limit exceeded")

        if response.status_code != 200:
            raise ValueError(
                f"RDAP returned HTTP {response.status_code}"
            )

        data = json_object(response)

        registration_date = get_event(
            data, "registration"
        )

        result.update({
            "registration_date": registration_date,

            "expiration_date": get_event(
                data, "expiration"
            ),

            "last_updated": get_event(
                data, "last changed"
            ),

            "domain_age": calculate_domain_age(
                registration_date
            ),

            "registrar": get_registrar(data),

            "domain_status": text_array(data.get("status", []))
        })

    except ProviderPayloadError:
        result["error"] = "Invalid RDAP response"

    except requests.RequestException:
        result["error"] = "RDAP connection failed"

    except (ValueError, KeyError) as error:
        result["error"] = str(error)

    return result


def get_domain_info(hostname):

    result = get_rdap_domain_info(hostname)

    result["registration_source"] = "RDAP"

    domain = result.get("registered_domain")

    # Try RNIDS WHOIS when RDAP is unavailable
    # for Serbian domains.

    if (
        domain
        and domain.lower().endswith(".rs")
        and result.get("error")
    ):

        whois_result = get_rs_whois_info(domain)

        return whois_result

    return result

