from fastapi import APIRouter, HTTPException

from concurrent.futures import ThreadPoolExecutor

from services.domain.domain_info import get_domain_info
from services.domain.infrastructure_info import get_infrastructure_info
from services.domain.ip_privacy import get_ip_privacy
from services.dns.dns_info import get_dns_info
from validators import validate_domain, validate_public_ip

router = APIRouter(prefix="/api")


@router.get("/domain/{domain}")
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

        return {
            **dns_data,
            **infrastructure,
            "registration": registration_data,
            "resolution_source": "Multi-resolver",
            "dns_records_source": "Cloudflare"
        }
    except ValueError as error:
        raise HTTPException(status_code=400, detail=str(error))


@router.get("/ip-privacy/{ip}")
def ip_privacy(ip: str):
    return get_ip_privacy(validate_public_ip(ip))
