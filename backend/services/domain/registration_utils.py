from datetime import datetime, timezone


def empty_registration(domain):
    return {
        "registered_domain": domain,
        "registration_date": None,
        "expiration_date": None,
        "last_updated": None,
        "domain_age": None,
        "registrar": None,
        "domain_status": [],
        "rdap_server": None
    }


def calculate_domain_age(registration_date, *, normalize_z=False):
    if not registration_date:
        return None

    try:
        if normalize_z:
            registration_date = registration_date.replace("Z", "+00:00")

        created = datetime.fromisoformat(registration_date)
        now = datetime.now(timezone.utc)

        return round(
            (now - created).total_seconds() / (365.2425 * 86400),
            2
        )

    except (ValueError, TypeError):
        return None