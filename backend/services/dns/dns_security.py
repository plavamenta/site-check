
import requests
import re
import tldextract
import dns.rdata
import dns.rdataclass
import dns.rdatatype

from concurrent.futures import ThreadPoolExecutor


DOH_URL = "https://dns.google/resolve"

extract_domain = tldextract.TLDExtract(
    suffix_list_urls=()
)


def doh_query(name, record_type):

    result = {
        "name": name,
        "type": record_type,
        "records": [],
        "authenticated": False,
        "response_code": None,
        "error": None
    }

    try:

        response = requests.get(
            DOH_URL,
            params={
                "name": name,
                "type": record_type,
                "do": "1",
                "cd": "0"
            },
            headers={
                "Accept": "application/dns-json"
            },
            timeout=(3, 5),
            allow_redirects=False
        )

        if response.status_code != 200:

            result["error"] = (
                f"DoH HTTP {response.status_code}"
            )

            return result

        data = response.json()

        result["response_code"] = data.get("Status")
        result["authenticated"] = data.get("AD") is True

        if data.get("TC"):

            result["error"] = "Truncated DNS response"

            return result

        if data.get("Status") not in [0, 3]:

            result["error"] = (
                f"DNS response code: {data.get('Status')}"
            )

            return result

        type_number = int(
            dns.rdatatype.from_text(record_type)
        )

        result["records"] = [
            item["data"]
            for item in data.get("Answer", [])
            if item.get("type") == type_number
        ]

    except requests.Timeout:

        result["error"] = "DNS request timed out"

    except requests.RequestException:

        result["error"] = "DoH connection failed"

    except (ValueError, KeyError):

        result["error"] = "Invalid DNS response"

    return result

def decode_txt(value):

    value = value.strip()

    if not value.startswith('"'):
        return value

    try:

        record = dns.rdata.from_text(
            dns.rdataclass.IN,
            dns.rdatatype.TXT,
            value
        )

        return b"".join(
            record.strings
        ).decode(
            "utf-8",
            errors="replace"
        )

    except Exception:

        return value.strip('"')



def get_txt_records(result):

    return [
        decode_txt(value)
        for value in result["records"]
    ]


# DNSSEC


def check_dnssec(domain):

    soa = doh_query(domain, "SOA")
    ds = doh_query(domain, "DS")

    result = {
        "status": "Unknown",
        "authenticated": soa["authenticated"],
        "ds_records": ds["records"],
        "error": None
    }

    if soa["error"]:

        result["error"] = soa["error"]

        return result

    if soa["response_code"] == 3:

        result["status"] = "NXDOMAIN"

    elif soa["authenticated"] and soa["records"]:

        result["status"] = "Validated"

    elif ds["records"]:

        result["status"] = "Not validated"

    elif not ds["error"] and not ds["records"]:

        result["status"] = "No DS observed"

    return result


# SPF


def check_spf(domain):

    query = doh_query(domain, "TXT")

    records = [
        value
        for value in get_txt_records(query)
        if re.match(
            r"^v=spf1(?:\s|$)",
            value,
            re.IGNORECASE
        )
    ]

    result = {
        "status": "Not found",
        "records": records,
        "policy": None,
        "error": query["error"]
    }

    if query["error"]:

        result["status"] = "Unavailable"

    elif len(records) > 1:

        result["status"] = "Multiple SPF records"

    elif len(records) == 1:

        result["status"] = "Present"

        last_term = records[0].split()[-1].lower()

        policies = {
            "-all": "Hard Fail",
            "~all": "Soft Fail",
            "?all": "Neutral",
            "+all": "Pass All",
            "all": "Pass All"
        }

        result["policy"] = policies.get(
            last_term,
            "Other / redirect"
        )

    return result


# DMARC


def check_dmarc(domain):

    query = doh_query(
        f"_dmarc.{domain}",
        "TXT"
    )

    records = [
        value
        for value in get_txt_records(query)
        if re.match(
            r"^v=DMARC1\s*(?:;|$)",
            value,
            re.IGNORECASE
        )
    ]

    result = {
        "status": "Not found",
        "records": records,
        "policy": None,
        "subdomain_policy": None,
        "error": query["error"]
    }

    if query["error"]:

        result["status"] = "Unavailable"

    elif len(records) > 1:

        result["status"] = "Multiple DMARC records"

    elif len(records) == 1:

        tags = {}

        for part in records[0].split(";"):

            if "=" in part:

                key, value = part.split("=", 1)

                tags[key.strip().lower()] = (
                    value.strip()
                )

        policy = tags.get("p")

        result["policy"] = policy

        result["subdomain_policy"] = tags.get("sp")

        if policy in [
            "none",
            "quarantine",
            "reject"
        ]:

            result["status"] = policy.capitalize()

        else:

            result["status"] = "Invalid policy"

    return result


# CAA


def check_caa(hostname):

    result = {
        "status": "Not found",
        "records": [],
        "record_domain": None,
        "error": None
    }

    labels = hostname.split(".")

    # Search the hostname and its parent names.
    # Bound the number of requests.

    for index in range(min(len(labels), 10)):

        candidate = ".".join(labels[index:])

        query = doh_query(candidate, "CAA")

        if query["error"]:

            result["status"] = "Unavailable"
            result["error"] = query["error"]

            return result

        if query["records"]:

            result.update({
                "status": "Present",
                "records": query["records"],
                "record_domain": candidate
            })

            return result

    if len(labels) > 10:
        result["status"] = "Search incomplete"

    return result


# DKIM


def check_dkim(domain, selector=None):

    result = {
        "status": "Not verified",
        "selector": selector,
        "records": [],
        "error": None
    }

    if not selector:

        return result

    if not re.fullmatch(
        r"[a-zA-Z0-9_-]{1,63}",
        selector
    ):

        raise ValueError("Invalid DKIM selector")

    query = doh_query(
        f"{selector}._domainkey.{domain}",
        "TXT"
    )

    records = [
        value
        for value in get_txt_records(query)
        if re.search(
            r"(?:^|;)\s*p\s*=",
            value
        )
    ]

    result["records"] = records

    if query["error"]:

        result["status"] = "Unavailable"
        result["error"] = query["error"]

    elif records:

        result["status"] = "Key record present"

    else:

        result["status"] = "Not found"

    return result


# Mail infrastructure


def check_mx(domain):

    query = doh_query(domain, "MX")

    if query["error"]:

        status = "Unavailable"

    elif query["records"] == ["0 ."]:

        status = "Null MX"

    elif query["records"]:

        status = "MX records present"

    else:

        status = "No MX records"

    return {
        "status": status,
        "records": query["records"],
        "error": query["error"]
    }


# Main analysis


def get_dns_security(domain, selector=None):

    extracted = extract_domain(domain)

    registered_domain = (
        extracted.top_domain_under_public_suffix
    )

    if not registered_domain:

        raise ValueError(
            "Invalid registered domain"
        )

    with ThreadPoolExecutor(max_workers=6) as executor:

        tasks = {
            "dnssec": executor.submit(
                check_dnssec, registered_domain
            ),

            "spf": executor.submit(
                check_spf, registered_domain
            ),

            "dmarc": executor.submit(
                check_dmarc, registered_domain
            ),

            "caa": executor.submit(
                check_caa, domain
            ),

            "dkim": executor.submit(
                check_dkim,
                registered_domain,
                selector
            ),

            "mx": executor.submit(
                check_mx, registered_domain
            )
        }

        results = {
            name: future.result()
            for name, future in tasks.items()
        }

    return {
        "domain": domain,
        "registered_domain": registered_domain,
        "source": "Google Public DNS (DoH)",
        **results
    }
