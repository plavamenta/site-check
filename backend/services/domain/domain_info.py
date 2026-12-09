
import requests
import tldextract
from services.domain.whois_info import get_rs_whois_info
from datetime import datetime, timezone
from functools import lru_cache


IANA_RDAP_URL = "https://data.iana.org/rdap/dns.json"

extract_domain = tldextract.TLDExtract(
    suffix_list_urls=()
)


@lru_cache(maxsize=1)
def get_rdap_services():

    response = requests.get(
        IANA_RDAP_URL,
        timeout=10,
        allow_redirects=False
    )

    if response.status_code != 200:
        raise ValueError("IANA registry unavailable")

    return response.json()["services"]


def get_rdap_server(domain):

    tld = domain.split(".")[-1]

    for extensions, servers in get_rdap_services():

        if tld in extensions:

            for server in servers:

                if server.startswith("https://"):
                    return server.rstrip("/")

    return None


def get_event(data, action):

    for event in data.get("events", []):

        if event.get("eventAction") == action:
            return event.get("eventDate")

    return None


def get_registrar(data):

    for entity in data.get("entities", []):

        if "registrar" not in entity.get("roles", []):
            continue

        vcard = entity.get("vcardArray", [])

        if len(vcard) >= 2:

            for field in vcard[1]:

                if len(field) >= 4 and field[0] == "fn":
                    return field[3]

    return None


def calculate_domain_age(registration_date):

    if not registration_date:
        return None

    try:
        created = datetime.fromisoformat(
            registration_date.replace("Z", "+00:00")
        )

        now = datetime.now(timezone.utc)

        return round(
            (now - created).total_seconds()
            / (365.2425 * 86400),
            2
        )

    except (ValueError, TypeError):
        return None


def get_rdap_domain_info(hostname):

    extracted = extract_domain(hostname)

    domain = extracted.top_domain_under_public_suffix

    result = {
        "registered_domain": domain or None,
        "registration_date": None,
        "expiration_date": None,
        "last_updated": None,
        "domain_age": None,
        "registrar": None,
        "domain_status": [],
        "rdap_server": None,
        "error": None
    }

    try:

        if not domain:
            raise ValueError("Unknown registered domain")

        server = get_rdap_server(domain)

        if not server:
            raise ValueError("RDAP is unavailable for this TLD")

        result["rdap_server"] = server

        response = requests.get(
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

        data = response.json()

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

            "domain_status": data.get("status", [])
        })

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

