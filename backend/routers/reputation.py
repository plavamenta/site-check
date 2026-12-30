import ipaddress
import os

from fastapi import APIRouter, HTTPException

from schemas.api import (
    API_ERROR_RESPONSES,
    AbuseIPDBData,
    APIResponse,
    ThreatFoxData,
    URLhausData,
    URLScanData,
    VirusTotalData,
)
from schemas.report import ProviderHealthData
from services.common.api_result import respond, response
from services.common.web_target import validate_provider_page_url
from services.reputation.abuseipdb import get_abuseipdb_reputation
from services.reputation.outcomes import reputation_outcome
from services.reputation.threatfox import get_threatfox_reputation
from services.reputation.urlhaus import get_urlhaus_reputation
from services.reputation.urlscan import get_urlscan_reputation
from services.reputation.virustotal_reputation import get_virustotal_reputation
from validators import validate_domain, validate_public_ip

router = APIRouter(responses=API_ERROR_RESPONSES, prefix="/api/reputation")


@router.get(
    "/provider-health",
    response_model=APIResponse[ProviderHealthData],
    response_model_exclude_unset=True,
)
def provider_health():
    """Configuration only: never expose credentials or contact external providers."""
    providers = {
        "VirusTotal": ("VIRUSTOTAL_API_KEY", "VT_API_KEY"),
        "AbuseIPDB": ("ABUSEIPDB_API_KEY",),
        "URLhaus": ("URLHAUS_API_KEY",),
        "urlscan.io": ("URLSCAN_API_KEY",),
        "ThreatFox": ("THREATFOX_API_KEY",),
    }
    return response(
        None,
        "Site/Check",
        {
            "providers": [
                {
                    "name": name,
                    "configured": any(bool(os.getenv(key, "").strip()) for key in keys),
                }
                for name, keys in providers.items()
            ],
        },
    )


@router.get(
    "/virustotal/{domain}",
    response_model=APIResponse[VirusTotalData],
    response_model_exclude_unset=True,
)
def virustotal_reputation(domain: str, url: str | None = None, refresh: bool = False):
    domain = validate_domain(domain)

    if url is None:
        return respond(
            domain,
            "VirusTotal",
            get_virustotal_reputation(domain, "domain", refresh=refresh),
            reputation_outcome,
        )

    try:
        validate_provider_page_url(domain, url)

    except ValueError as error:
        raise HTTPException(
            status_code=400,
            detail=(
                "Enter a public HTTP(S) URL belonging "
                "to the selected hostname, without "
                "credentials, query parameters or fragments."
            ),
        ) from error

    return respond(
        url,
        "VirusTotal",
        get_virustotal_reputation(url, "url", refresh=refresh),
        reputation_outcome,
    )


@router.get(
    "/abuseipdb/{ip}",
    response_model=APIResponse[AbuseIPDBData],
    response_model_exclude_unset=True,
)
def abuseipdb_reputation(ip: str, refresh: bool = False):
    try:
        ip = validate_public_ip(ip)
        return respond(
            ip,
            "AbuseIPDB",
            get_abuseipdb_reputation(ip, refresh=refresh),
            reputation_outcome,
        )
    except ValueError as error:
        raise HTTPException(status_code=400, detail=str(error)) from error


@router.get(
    "/urlhaus/{domain}",
    response_model=APIResponse[URLhausData],
    response_model_exclude_unset=True,
)
def urlhaus_reputation(domain: str, refresh: bool = False):
    domain = validate_domain(domain)
    return respond(
        domain, "URLhaus", get_urlhaus_reputation(domain, refresh), reputation_outcome
    )


@router.get(
    "/urlscan/{domain}",
    response_model=APIResponse[URLScanData],
    response_model_exclude_unset=True,
)
def urlscan_reputation(domain: str, refresh: bool = False):
    domain = validate_domain(domain)
    return respond(
        domain,
        "urlscan.io",
        get_urlscan_reputation(domain, refresh),
        reputation_outcome,
    )


@router.get("/threatfox/{indicator}", response_model=APIResponse[ThreatFoxData])
def threatfox_reputation(indicator: str, refresh: bool = False):
    if "%" in indicator:
        raise HTTPException(
            status_code=400, detail="Scoped IP addresses are not supported"
        )
    try:
        ipaddress.ip_address(indicator)
    except ValueError:
        target = validate_domain(indicator)
        kind = "domain"
    else:
        target = validate_public_ip(indicator)
        kind = "ip"
    report = get_threatfox_reputation(target, kind, refresh=refresh)
    return respond(target, "ThreatFox", report, reputation_outcome)
