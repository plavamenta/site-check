import ipaddress

from fastapi import APIRouter, HTTPException
from pydantic import BaseModel, Field

from services.discovery.subdomains import get_subdomains
from services.discovery.dns_verify import verify_subdomains
from services.discovery.reverse_ip import get_reverse_ip
from services.dns.dns_comparison import compare_dns_resolvers
from services.common.network import is_public_ip
from services.common.investigation_scope import describe_scope, is_in_scope
from validators import validate_domain, validate_public_ip
from services.discovery.cloud_storage import get_cloud_storage
from services.discovery.content_discovery import get_content_discovery
from services.discovery.dangling_dns import get_dangling_dns
from services.discovery.wildcard_dns import get_wildcard_dns

router = APIRouter(prefix="/api")


class DNSVerificationRequest(BaseModel):
    hostnames: list[str] = Field(min_length=1, max_length=15)


def require_scope(domain):
    domain = validate_domain(domain)
    try:
        return describe_scope(domain)
    except ValueError as error:
        raise HTTPException(status_code=400, detail=str(error)) from error


@router.get("/investigation-scope/{domain}")
def investigation_scope(domain: str):
    return require_scope(domain)


@router.get("/subdomains/{domain}")
def subdomain_info(domain: str):
    domain = require_scope(domain)["target_hostname"]
    return get_subdomains(domain)


@router.post("/subdomains/{domain}/verify")
def verify_subdomain_dns(domain: str, request: DNSVerificationRequest):
    domain = require_scope(domain)["target_hostname"]

    validated_hostnames = []

    for hostname in request.hostnames:
        hostname = validate_domain(hostname)

        if not is_in_scope(hostname, domain, include_apex=False):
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

@router.get("/cloud-storage/{domain}")
def cloud_storage_lookup(domain: str, hostname: str | None = None):
    domain = require_scope(domain)["target_hostname"]
    hostname = validate_domain(hostname or domain)

    if not is_in_scope(hostname, domain):
        raise HTTPException(
            status_code=400,
            detail="Hostname does not belong to the target domain"
        )

    return get_cloud_storage(domain, hostname)

@router.get("/cloud-storage/{domain}/content")
def cloud_content_lookup(
    domain: str,
    hostname: str | None = None
):
    domain = require_scope(domain)["target_hostname"]
    hostname = validate_domain(hostname or domain)

    if not is_in_scope(hostname, domain):
        raise HTTPException(
            status_code=400,
            detail="Hostname does not belong to the target domain"
        )

    return get_content_discovery(hostname)

@router.get("/dangling-dns/{domain}")
def dangling_dns_lookup(domain: str, hostname: str):
    domain = require_scope(domain)["target_hostname"]
    hostname = validate_domain(hostname)

    if not is_in_scope(hostname, domain):
        raise HTTPException(
            status_code=400,
            detail="Hostname must belong to the selected domain"
        )

    return get_dangling_dns(domain, hostname)

@router.get("/wildcard-dns/{domain}")
def wildcard_dns_lookup(domain: str):
    domain = require_scope(domain)["target_hostname"]
    return get_wildcard_dns(domain)