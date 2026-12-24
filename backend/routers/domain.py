from schemas.api import API_ERROR_RESPONSES, APIResponse, DomainData, ReportResponse
from schemas.domain_history import CertificateHistoryData, DNSHistoryData
from services.common.api_result import wrap, dns_address_statuses
from fastapi import APIRouter, HTTPException

from concurrent.futures import ThreadPoolExecutor

from services.domain.domain_info import get_domain_info
from services.domain.certificate_history import get_certificate_history
from services.domain.dns_history import get_dns_history
from services.common.investigation_scope import describe_scope
from services.domain.infrastructure_info import get_infrastructure_info
from services.domain.ip_privacy import get_ip_privacy
from services.dns.dns_info import get_dns_info
from validators import validate_domain, validate_public_ip

router = APIRouter(responses=API_ERROR_RESPONSES, prefix="/api")


@router.get("/domain/{domain}", response_model=APIResponse[DomainData])
def domain_info(domain: str):
    domain = validate_domain(domain)

    try:
        with ThreadPoolExecutor(max_workers=3) as executor:
            registration_future = executor.submit(
                get_domain_info, domain
            )

            dns_future = executor.submit(
                get_dns_info, domain, "cloudflare"
            )

            infrastructure_future = executor.submit(
                get_infrastructure_info, domain
            )

            registration_data = registration_future.result()
            dns_data = dns_future.result()
            infrastructure = infrastructure_future.result()

        data = {
            **dns_data,
            **infrastructure,
            "registration": registration_data,
            "resolution_source": "Multi-resolver",
            "dns_records_source": "Cloudflare",
            "dns_address_status": dns_address_statuses(infrastructure["dns_comparison"])
        }
        return wrap(domain, "DNS / RDAP / WHOIS / TLS / IPinfo", data, "domain", cached=False)
    except ValueError as error:
        raise HTTPException(status_code=400, detail=str(error))


@router.get("/ip-privacy/{ip}", response_model=ReportResponse)
def ip_privacy(ip: str):
    ip = validate_public_ip(ip)
    return wrap(ip, "ProxyCheck.io", get_ip_privacy(ip), "privacy")


def validate_history_hostname(domain):
    hostname = validate_domain(domain)
    try:
        return describe_scope(hostname)["target_hostname"]
    except ValueError as error:
        raise HTTPException(status_code=400, detail=str(error)) from error


@router.get("/domain/{domain}/certificate-history", response_model=APIResponse[CertificateHistoryData])
def certificate_history(domain: str, refresh: bool = False):
    return get_certificate_history(validate_history_hostname(domain), refresh=refresh)


@router.get("/domain/{domain}/dns-history", response_model=APIResponse[DNSHistoryData])
def dns_history(domain: str, refresh: bool = False):
    return get_dns_history(validate_history_hostname(domain), refresh=refresh)
