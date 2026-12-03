
import requests
import re
import json
import time

from functools import lru_cache
from services.domain_info import extract_domain


CRT_URL = "https://crt.sh/"

MAX_RESULTS = 1000
MAX_RESPONSE_BYTES = 10 * 1024 * 1024


def is_valid_hostname(hostname):

    pattern = (
        r"(?=.{1,253}$)"
        r"(?:[a-z0-9](?:[a-z0-9-]{0,61}"
        r"[a-z0-9])?\.)+"
        r"[a-z](?:[a-z0-9-]{0,61}[a-z0-9])?"
    )

    return bool(re.fullmatch(pattern, hostname))


@lru_cache(maxsize=64)
def query_crt_sh(domain, cache_period):

    with requests.get(
        CRT_URL,
        params={
            "q": f"%.{domain}",
            "output": "json"
        },
        timeout=(5, 20),
        stream=True,
        allow_redirects=False
    ) as response:

        if response.status_code != 200:
            raise ValueError(
                f"crt.sh returned HTTP "
                f"{response.status_code}"
            )

        content = bytearray()
        started = time.monotonic()

        for chunk in response.iter_content(
            chunk_size=65536
        ):

            if time.monotonic() - started > 30:
                raise ValueError(
                    "Certificate search timed out"
                )

            content.extend(chunk)

            if len(content) > MAX_RESPONSE_BYTES:
                raise ValueError(
                    "Certificate response too large"
                )

    records = json.loads(content)

    if not isinstance(records, list):
        raise ValueError("Invalid crt.sh response")

    subdomains = set()

    for record in records:

        if not isinstance(record, dict):
            continue

        names = record.get("name_value", "")

        if not isinstance(names, str):
            continue

        for name in names.splitlines():

            name = name.lower().strip().rstrip(".")

            # A wildcard is not a concrete hostname
            if "*" in name:
                continue

            if not name.endswith(f".{domain}"):
                continue

            if not is_valid_hostname(name):
                continue

            subdomains.add(name)

    discovered = sorted(subdomains)

    return {
        "total_found": len(discovered),
        "subdomains": discovered[:MAX_RESULTS],
        "truncated": len(discovered) > MAX_RESULTS
    }


def get_subdomains(hostname):

    extracted = extract_domain(hostname)
    domain = extracted.top_domain_under_public_suffix

    result = {
        "domain": domain or hostname,
        "total_found": 0,
        "subdomains": [],
        "truncated": False,
        "source": "crt.sh",
        "error": None
    }

    if not domain:
        result["error"] = "Unknown registered domain"
        return result

    try:

        # Refresh cached results approximately hourly
        cache_period = int(time.time() // 3600)

        discovered = query_crt_sh(
            domain, cache_period
        )

        result.update(discovered)

    except requests.Timeout:
        result["error"] = "Certificate search timed out"

    except requests.RequestException:
        result["error"] = "Could not connect to crt.sh"

    except ValueError as error:
        result["error"] = str(error)

    return result
