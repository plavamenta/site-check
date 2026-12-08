
import socket
import re
import time

from datetime import datetime, timezone
from zoneinfo import ZoneInfo
from functools import lru_cache


WHOIS_SERVER = "whois.rnids.rs"
WHOIS_PORT = 43

SERBIAN_TIMEZONE = ZoneInfo("Europe/Belgrade")

MAX_RESPONSE_SIZE = 128 * 1024


def parse_whois_date(value):

    if not value:
        return None

    formats = [
        "%d.%m.%Y %H:%M:%S",
        "%d.%m.%Y"
    ]

    for date_format in formats:

        try:

            parsed = datetime.strptime(
                value.strip(),
                date_format
            )

            return parsed.replace(
                tzinfo=SERBIAN_TIMEZONE
            ).astimezone(
                timezone.utc
            ).isoformat()

        except ValueError:
            continue

    return None


def calculate_age(registration_date):

    if not registration_date:
        return None

    try:

        registered = datetime.fromisoformat(
            registration_date
        )

        now = datetime.now(timezone.utc)

        return round(
            (now - registered).total_seconds()
            / (365.2425 * 86400),
            2
        )

    except (ValueError, TypeError):
        return None


def query_whois(domain):

    if not re.fullmatch(
        r"(?=.{1,253}$)"
        r"(?:[a-z0-9](?:[a-z0-9-]{0,61}"
        r"[a-z0-9])?\.)+rs",
        domain
    ):
        raise ValueError("Invalid .rs domain")

    response = bytearray()

    deadline = time.monotonic() + 12

    with socket.create_connection(
        (WHOIS_SERVER, WHOIS_PORT),
        timeout=5
    ) as sock:

        sock.sendall(
            f"{domain}\r\n".encode("ascii")
        )

        while True:

            remaining = deadline - time.monotonic()

            if remaining <= 0:
                raise socket.timeout()

            sock.settimeout(min(remaining, 5))

            chunk = sock.recv(4096)

            if not chunk:
                break

            response.extend(chunk)

            if len(response) > MAX_RESPONSE_SIZE:
                raise ValueError(
                    "WHOIS response exceeds size limit"
                )

    return response.decode(
        "utf-8",
        errors="replace"
    )


def parse_whois(raw_data):

    fields = {}

    for line in raw_data.splitlines():

        line = line.strip()

        if not line or line.startswith("%"):
            continue

        if ":" not in line:
            continue

        key, value = line.split(":", 1)

        key = key.lower().strip()
        value = value.strip()

        allowed_fields = {
            "domain name",
            "domain status",
            "registration date",
            "modification date",
            "expiration date",
            "registrar"
        }

        if key in allowed_fields:

            fields.setdefault(
                key, []
            ).append(value)

    def first(key):

        values = fields.get(key, [])

        return values[0] if values else None

    statuses = []

    for status in fields.get("domain status", []):

        # Remove explanatory URLs from status values

        status = re.split(
            r"\s+https?://",
            status,
            maxsplit=1
        )[0].strip()

        if status and status not in statuses:
            statuses.append(status)

    registration_date = parse_whois_date(
        first("registration date")
    )

    return {
        "registered_domain": first("domain name"),

        "registration_date": registration_date,

        "expiration_date": parse_whois_date(
            first("expiration date")
        ),

        "last_updated": parse_whois_date(
            first("modification date")
        ),

        "domain_age": calculate_age(
            registration_date
        ),

        "registrar": first("registrar"),

        "domain_status": statuses
    }


@lru_cache(maxsize=256)
def lookup_rs_registration(domain, cache_period):

    raw_data = query_whois(domain)

    parsed = parse_whois(raw_data)

    if not parsed["registered_domain"]:

        raise ValueError(
            "No usable domain registration "
            "record returned by RNIDS"
        )

    if parsed["registered_domain"].lower().rstrip(".") != domain:

        raise ValueError(
            "WHOIS returned an unexpected domain"
        )

    return parsed


def get_rs_whois_info(domain):

    domain = domain.lower().strip().rstrip(".")

    result = {
        "registered_domain": domain,
        "registration_date": None,
        "expiration_date": None,
        "last_updated": None,
        "domain_age": None,
        "registrar": None,
        "domain_status": [],
        "rdap_server": None,
        "whois_server": WHOIS_SERVER,
        "registration_source": "WHOIS (RNIDS)",
        "error": None
    }

    try:

        cache_period = int(
            time.time() // 3600
        )

        parsed = lookup_rs_registration(
            domain,
            cache_period
        )

        result.update(parsed)

    except socket.timeout:

        result["error"] = "RNIDS WHOIS request timed out"

    except OSError:

        result["error"] = (
            "Unable to connect to RNIDS WHOIS server"
        )

    except ValueError as error:

        result["error"] = str(error)

    return result
