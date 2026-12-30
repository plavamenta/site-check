import ipaddress
from typing import Literal

from fastapi import HTTPException
from services.common.domains import DOMAIN_PATTERN
from services.common.network import is_public_ip
from services.common.web_target import build_page_target

WebScheme = Literal["http", "https"]


def validate_domain(domain: str) -> str:
    domain = domain.lower().strip().rstrip(".")

    if not DOMAIN_PATTERN.fullmatch(domain):
        raise HTTPException(status_code=400, detail="Invalid domain name")

    return domain


def validate_public_ip(ip: str) -> str:
    try:
        address = str(ipaddress.ip_address(ip))
    except ValueError as error:
        raise HTTPException(status_code=400, detail="Invalid IP address") from error

    if not is_public_ip(address):
        raise HTTPException(
            status_code=400,
            detail="Only public IP addresses are supported"
        )

    return address


def validate_web_target(hostname, path="/", scheme="https"):
    try:
        return build_page_target(hostname, path, scheme)
    except ValueError as error:
        raise HTTPException(status_code=400, detail=str(error)) from error
