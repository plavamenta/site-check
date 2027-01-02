import ipaddress
from typing import Annotated

from fastapi import APIRouter, HTTPException, Query
from pydantic import BaseModel, Field

from schemas.api import (
    API_ERROR_RESPONSES,
    APIResponse,
    APIStatus,
    DiscoveryData,
    DNSVerificationData,
    ReverseIPData,
    ReverseIPVerificationData,
    ScopeData,
    SubdomainsData,
)
from schemas.discovery import (
    CloudStorageData,
    ContentDiscoveryData,
    DanglingDNSData,
    WildcardDNSData,
)
from services.common.api_result import respond, response
from services.common.investigation_scope import describe_scope, is_in_scope
from services.common.network import is_public_ip
from services.discovery.cloud_storage import get_cloud_storage
from services.discovery.content_discovery import get_content_discovery
from services.discovery.dangling_dns import get_dangling_dns
from services.discovery.dns_verify import verify_subdomains
from services.discovery.outcomes import (
    cloud_outcome,
    content_outcome,
    dangling_outcome,
    reverse_ip_outcome,
    subdomains_outcome,
    wildcard_outcome,
)
from services.discovery.reverse_ip import (
    CURSOR_PATTERN,
    association_for,
    cached_page,
    get_reverse_ip,
)
from services.discovery.subdomains import (
    MAX_PAGE_SIZE,
    PAGE_SIZE,
    SnapshotExpired,
    get_subdomains,
)
from services.discovery.wildcard_dns import get_wildcard_dns
from services.dns.dns_comparison import compare_dns_resolvers
from services.dns.outcomes import dns_comparison_outcome, verification_outcome
from validators import validate_domain, validate_public_ip

router = APIRouter(responses=API_ERROR_RESPONSES, prefix="/api")


class DNSVerificationRequest(BaseModel):
    hostnames: list[str] = Field(min_length=1, max_length=15)


def require_scope(domain):
    domain = validate_domain(domain)
    try:
        return describe_scope(domain)
    except ValueError as error:
        raise HTTPException(status_code=400, detail=str(error)) from error


@router.get("/investigation-scope/{domain}", response_model=APIResponse[ScopeData])
def investigation_scope(domain: str):
    data = require_scope(domain)
    return response(data["target_hostname"], "Public Suffix List", data, cached=False)


@router.get("/subdomains/{domain}", response_model=APIResponse[SubdomainsData])
def subdomain_info(
    domain: str,
    page: Annotated[int, Query(ge=1)] = 1,
    page_size: Annotated[int, Query(ge=1, le=MAX_PAGE_SIZE)] = PAGE_SIZE,
    search: Annotated[str, Query(max_length=253)] = "",
    provider: Annotated[str, Query(max_length=64)] = "",
    hide_dynamic: bool = False,
    interesting: bool = False,
    refresh: bool = False,
    snapshot_id: Annotated[str | None, Query(pattern=r"^[a-f0-9]{32}$")] = None,
):
    domain = require_scope(domain)["target_hostname"]
    if refresh and snapshot_id is not None:
        raise HTTPException(
            status_code=400, detail="Refresh must start a new discovery snapshot"
        )
    try:
        data = get_subdomains(
            domain,
            page=page,
            page_size=page_size,
            search=search,
            provider=provider.strip().lower(),
            hide_dynamic=hide_dynamic,
            interesting=interesting,
            refresh=refresh,
            snapshot_id=snapshot_id,
        )
    except SnapshotExpired as error:
        raise HTTPException(
            status_code=409,
            detail="Discovery snapshot expired or changed. Refresh discovery to continue.",
        ) from error
    return respond(domain, "Subfinder", data, subdomains_outcome)


@router.post(
    "/subdomains/{domain}/verify", response_model=APIResponse[DNSVerificationData]
)
def verify_subdomain_dns(domain: str, request: DNSVerificationRequest):
    domain = require_scope(domain)["target_hostname"]

    validated_hostnames = []

    for hostname in request.hostnames:
        hostname = validate_domain(hostname)

        if not is_in_scope(hostname, domain, include_apex=False):
            raise HTTPException(
                status_code=400, detail="Hostname does not belong to the target domain"
            )

        validated_hostnames.append(hostname)

    return respond(
        domain,
        "Cloudflare / Google DNS",
        verify_subdomains(validated_hostnames),
        verification_outcome,
        cached=False,
    )


@router.get("/discovery/{domain}", response_model=APIResponse[DiscoveryData])
def discovery_info(domain: str, refresh: bool = False):
    domain = validate_domain(domain)
    comparison = compare_dns_resolvers(domain, refresh=refresh)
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

    status, warnings = dns_comparison_outcome(comparison)
    # An incomplete DNS lookup cannot prove that public addresses are absent.
    if status == APIStatus.OK and not addresses:
        status = APIStatus.NO_DATA
        warnings.append("DNS returned addresses, but none were public.")
    data = {
        "domain": domain,
        "public_addresses": addresses,
        "resolution_status": status.value,
    }
    return response(
        domain,
        "Multi-resolver DNS",
        data,
        status,
        warnings=warnings,
        checked_at=comparison.get("checked_at"),
        cached=comparison.get("cached"),
    )


class ReverseIPVerificationRequest(DNSVerificationRequest):
    cursor: str | None = Field(default=None, pattern=CURSOR_PATTERN)


@router.get("/reverse-ip/{ip}", response_model=APIResponse[ReverseIPData])
def reverse_ip_lookup(
    ip: str,
    cursor: Annotated[str | None, Query(pattern=CURSOR_PATTERN)] = None,
):
    ip = validate_public_ip(ip)
    report = get_reverse_ip(ip, cursor=cursor)
    return respond(ip, "VirusTotal", report, reverse_ip_outcome)


@router.post(
    "/reverse-ip/{ip}/verify", response_model=APIResponse[ReverseIPVerificationData]
)
def verify_reverse_ip(ip: str, request: ReverseIPVerificationRequest):
    ip = validate_public_ip(ip)
    hostnames = list(dict.fromkeys(validate_domain(name) for name in request.hostnames))
    page = cached_page(ip, request.cursor)
    if page is None:
        raise HTTPException(
            status_code=409, detail="Reverse IP page expired. Run the lookup again."
        )
    if not set(hostnames).issubset(page["domains"]):
        raise HTTPException(
            status_code=400, detail="Hostname was not returned on this Reverse IP page"
        )
    report = verify_subdomains(hostnames)
    report = {
        **report,
        "ip": ip,
        "results": [
            {**row, "association": association_for(ip, row)}
            for row in report["results"]
        ],
    }
    return respond(
        ip, "Cloudflare / Google DNS", report, verification_outcome, cached=False
    )


@router.get(
    "/cloud-storage/{domain}",
    response_model=APIResponse[CloudStorageData],
    response_model_exclude_unset=True,
)
def cloud_storage_lookup(domain: str, hostname: str | None = None):
    domain = require_scope(domain)["target_hostname"]
    hostname = validate_domain(hostname or domain)

    if not is_in_scope(hostname, domain):
        raise HTTPException(
            status_code=400, detail="Hostname does not belong to the target domain"
        )

    return respond(
        hostname,
        "DNS CNAME",
        get_cloud_storage(domain, hostname),
        cloud_outcome,
        cached=False,
    )


@router.get(
    "/cloud-storage/{domain}/content",
    response_model=APIResponse[ContentDiscoveryData],
    response_model_exclude_unset=True,
)
def cloud_content_lookup(domain: str, hostname: str | None = None):
    domain = require_scope(domain)["target_hostname"]
    hostname = validate_domain(hostname or domain)

    if not is_in_scope(hostname, domain):
        raise HTTPException(
            status_code=400, detail="Hostname does not belong to the target domain"
        )

    return respond(
        hostname,
        "HTTPS content discovery",
        get_content_discovery(hostname),
        content_outcome,
        cached=False,
    )


@router.get(
    "/dangling-dns/{domain}",
    response_model=APIResponse[DanglingDNSData],
    response_model_exclude_unset=True,
)
def dangling_dns_lookup(domain: str, hostname: str):
    domain = require_scope(domain)["target_hostname"]
    hostname = validate_domain(hostname)

    if not is_in_scope(hostname, domain):
        raise HTTPException(
            status_code=400, detail="Hostname must belong to the selected domain"
        )

    return respond(
        hostname, "DNS CNAME", get_dangling_dns(domain, hostname), dangling_outcome
    )


@router.get(
    "/wildcard-dns/{domain}",
    response_model=APIResponse[WildcardDNSData],
    response_model_exclude_unset=True,
)
def wildcard_dns_lookup(domain: str):
    domain = require_scope(domain)["target_hostname"]
    return respond(
        domain, "Multi-resolver DNS", get_wildcard_dns(domain), wildcard_outcome
    )
