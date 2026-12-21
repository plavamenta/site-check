import ipaddress

import tldextract
from fastapi import APIRouter, HTTPException
from pydantic import BaseModel, Field

from services.discovery.subdomains import get_subdomains
from services.discovery.dns_verify import verify_subdomains
from services.discovery.reverse_ip import get_reverse_ip
from services.dns.dns_comparison import compare_dns_resolvers
from services.common.network import is_public_ip
from validators import validate_domain, validate_public_ip

router = APIRouter(prefix="/api")


class DNSVerificationRequest(BaseModel):
    hostnames: list[str] = Field(min_length=1, max_length=15)


@router.get("/subdomains/{domain}")
def subdomain_info(domain: str):
    domain = validate_domain(domain)
    return get_subdomains(domain)


@router.post("/subdomains/{domain}/verify")
def verify_subdomain_dns(domain: str, request: DNSVerificationRequest):
    domain = validate_domain(domain)

    extract = tldextract.TLDExtract(suffix_list_urls=())
    registered_domain = extract(domain).top_domain_under_public_suffix

    if not registered_domain:
        raise HTTPException(status_code=400, detail="Invalid registered domain")

    validated_hostnames = []

    for hostname in request.hostnames:
        hostname = validate_domain(hostname)

        if not hostname.endswith("." + registered_domain):
            raise HTTPException(
                status_code=400,
                detail="Hostname does not belong to the target domain"
            )

        validated_hostnames.append(hostname)

    return verify_subdomains(validated_hostnames)


@router.get("/discovery/{domain}")
def discovery_info(domain: str):
    domain = validate_domain(domain)
    comparison = compare_dns_resolvers(domain)
    addresses = []

    for resolver in comparison["resolvers"]:
        resolved = resolver["ipv4"] + resolver["ipv6"]

        for address in resolved:
            try:
                address = str(ipaddress.ip_address(address))
            except ValueError:
                continue

            if is_public_ip(address):
                addresses.append(address)

    addresses = list(dict.fromkeys(addresses))

    return {
        "domain": domain,
        "public_addresses": addresses
    }


@router.get("/reverse-ip/{ip}")
def reverse_ip_lookup(ip: str):
    return get_reverse_ip(validate_public_ip(ip))
