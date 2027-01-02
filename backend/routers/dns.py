from fastapi import APIRouter, HTTPException

from schemas.api import (
    API_ERROR_RESPONSES,
    APIResponse,
    DNSComparisonData,
    DNSRecordsData,
)
from schemas.dns import DNSSecurityData
from services.common.api_result import respond
from services.dns.dns_comparison import compare_dns_resolvers
from services.dns.dns_records import get_detailed_dns_records
from services.dns.dns_security import get_dns_security
from services.dns.outcomes import (
    dns_comparison_outcome,
    dns_security_outcome,
    records_outcome,
)
from validators import validate_domain

router = APIRouter(responses=API_ERROR_RESPONSES, prefix="/api")


@router.get("/dns-comparison/{domain}", response_model=APIResponse[DNSComparisonData])
def dns_comparison(domain: str, refresh: bool = False):
    domain = validate_domain(domain)
    return respond(
        domain,
        "Multi-resolver DNS",
        compare_dns_resolvers(domain, refresh=refresh),
        dns_comparison_outcome,
    )


@router.get("/dns-records/{domain}", response_model=APIResponse[DNSRecordsData])
def detailed_dns_records(domain: str, resolver: str = "cloudflare"):
    domain = validate_domain(domain)

    try:
        data = get_detailed_dns_records(domain, resolver)
        return respond(
            domain, data["resolver_name"], data, records_outcome, cached=False
        )
    except ValueError as error:
        raise HTTPException(status_code=400, detail=str(error)) from error


@router.get(
    "/dns-security/{domain}",
    response_model=APIResponse[DNSSecurityData],
    response_model_exclude_unset=True,
)
def dns_security(domain: str, selector: str | None = None):
    domain = validate_domain(domain)

    try:
        return respond(
            domain,
            "Google Public DNS (DoH)",
            get_dns_security(domain, selector),
            dns_security_outcome,
            cached=False,
        )
    except ValueError as error:
        raise HTTPException(status_code=400, detail=str(error)) from error
