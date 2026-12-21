import ipaddress

from fastapi import HTTPException

from services.common.domains import DOMAIN_PATTERN
from services.common.network import is_public_ip


def validate_domain(domain: str) -> str:
    domain = domain.lower().strip().rstrip(".")

    if not DOMAIN_PATTERN.fullmatch(domain):
        raise HTTPException(status_code=400, detail="Invalid domain name")

    return domain


def validate_public_ip(ip: str) -> str:
    try:
        address = str(ipaddress.ip_address(ip))
    except ValueError:
        raise HTTPException(status_code=400, detail="Invalid IP address")

    if not is_public_ip(address):
        raise HTTPException(
            status_code=400,
            detail="Only public IP addresses are supported"
        )

    return address
