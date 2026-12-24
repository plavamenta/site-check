from schemas.api import (API_ERROR_RESPONSES, APIResponse, ReportResponse,
                         DNSComparisonData, DNSRecordsData)
from services.common.api_result import wrap
from fastapi import APIRouter, HTTPException

from services.dns.dns_comparison import compare_dns_resolvers
from services.dns.dns_records import get_detailed_dns_records
from services.dns.dns_security import get_dns_security
from validators import validate_domain

router = APIRouter(responses=API_ERROR_RESPONSES, prefix="/api")


@router.get("/dns-comparison/{domain}", response_model=APIResponse[DNSComparisonData])
def dns_comparison(domain: str):
    domain = validate_domain(domain)
    return wrap(domain, "Multi-resolver DNS", compare_dns_resolvers(domain), "dns_comparison")


@router.get("/dns-records/{domain}", response_model=APIResponse[DNSRecordsData])
def detailed_dns_records(domain: str, resolver: str = "cloudflare"):
    domain = validate_domain(domain)

    try:
        data = get_detailed_dns_records(domain, resolver)
        return wrap(domain, data["resolver_name"], data, "dns_records", cached=False)
    except ValueError as error:
        raise HTTPException(status_code=400, detail=str(error))


@router.get("/dns-security/{domain}", response_model=ReportResponse)
def dns_security(domain: str, selector: str | None = None):
    domain = validate_domain(domain)

    try:
        return wrap(domain, "Google Public DNS (DoH)", get_dns_security(domain, selector),
                    "dns_security", cached=False)
    except ValueError as error:
        raise HTTPException(status_code=400, detail=str(error))
