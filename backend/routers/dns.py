from fastapi import APIRouter, HTTPException

from services.dns.dns_comparison import compare_dns_resolvers
from services.dns.dns_records import get_detailed_dns_records
from services.dns.dns_security import get_dns_security
from validators import validate_domain

router = APIRouter(prefix="/api")


@router.get("/dns-comparison/{domain}")
def dns_comparison(domain: str):
    domain = validate_domain(domain)
    return compare_dns_resolvers(domain)


@router.get("/dns-records/{domain}")
def detailed_dns_records(domain: str, resolver: str = "cloudflare"):
    domain = validate_domain(domain)

    try:
        return get_detailed_dns_records(domain, resolver)
    except ValueError as error:
        raise HTTPException(status_code=400, detail=str(error))


@router.get("/dns-security/{domain}")
def dns_security(domain: str, selector: str | None = None):
    domain = validate_domain(domain)

    try:
        return get_dns_security(domain, selector)
    except ValueError as error:
        raise HTTPException(status_code=400, detail=str(error))
