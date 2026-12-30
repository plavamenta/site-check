from fastapi import APIRouter, HTTPException

from schemas.api import API_ERROR_RESPONSES, APIResponse
from schemas.server_side import (
    CORSData,
    CORSPreflightData,
    HSTSPreloadData,
    PublicDocumentsData,
    SecurityHeadersData,
    TLSCapabilitiesData,
)
from services.common.api_result import respond
from services.server_side.cors_analysis import get_cors_analysis
from services.server_side.cors_preflight import get_cors_preflight
from services.server_side.hsts_preload import get_hsts_preload
from services.server_side.outcomes import (
    cors_outcome,
    documents_outcome,
    headers_outcome,
    hsts_outcome,
    tls_outcome,
)
from services.server_side.public_documents import get_public_documents
from services.server_side.security_headers import get_security_headers
from services.server_side.tls_capabilities import get_tls_capabilities
from validators import WebScheme, validate_domain, validate_web_target

router = APIRouter(responses=API_ERROR_RESPONSES, prefix="/api/server-side")


@router.get(
    "/headers/{domain}",
    response_model=APIResponse[SecurityHeadersData],
    response_model_exclude_unset=True,
)
def security_headers(
    domain: str, refresh: bool = False, path: str = "/", scheme: WebScheme = "https"
):
    domain = validate_domain(domain)

    target = validate_web_target(domain, path, scheme)

    return respond(
        target,
        "HTTP response",
        get_security_headers(domain, refresh=refresh, path=path, scheme=scheme),
        headers_outcome,
    )


@router.get(
    "/cors/{domain}",
    response_model=APIResponse[CORSData],
    response_model_exclude_unset=True,
)
def cors_analysis(
    domain: str, path: str = "/", scheme: WebScheme = "https", refresh: bool = False
):
    domain = validate_domain(domain)

    target = validate_web_target(domain, path, scheme)
    data = get_cors_analysis(domain, path=path, scheme=scheme, refresh=refresh)
    return respond(target, "CORS probes", data, cors_outcome)


@router.get(
    "/cors-preflight/{domain}",
    response_model=APIResponse[CORSPreflightData],
    response_model_exclude_unset=True,
)
def cors_preflight(
    domain: str, path: str = "/", scheme: WebScheme = "https", refresh: bool = False
):
    domain = validate_domain(domain)
    target = validate_web_target(domain, path, scheme)
    data = get_cors_preflight(domain, path=path, scheme=scheme, refresh=refresh)
    return respond(target, "OPTIONS / CORS preflight", data, cors_outcome)


@router.get(
    "/hsts-preload/{domain}",
    response_model=APIResponse[HSTSPreloadData],
    response_model_exclude_unset=True,
)
def hsts_preload(domain: str, refresh: bool = False):
    domain = validate_domain(domain)
    try:
        return respond(
            domain,
            "hstspreload.org",
            get_hsts_preload(domain, refresh=refresh),
            hsts_outcome,
        )
    except ValueError as error:
        raise HTTPException(status_code=400, detail="Invalid domain") from error


@router.get(
    "/public-documents/{domain}",
    response_model=APIResponse[PublicDocumentsData],
    response_model_exclude_unset=True,
)
def public_documents(domain: str, refresh: bool = False):
    domain = validate_domain(domain)
    return respond(
        domain,
        "HTTPS public documents",
        get_public_documents(domain, refresh=refresh),
        documents_outcome,
    )


@router.get(
    "/tls-capabilities/{domain}",
    response_model=APIResponse[TLSCapabilitiesData],
    response_model_exclude_unset=True,
)
def tls_capabilities(domain: str, refresh: bool = False):
    domain = validate_domain(domain)
    return respond(
        domain,
        "TLS handshake",
        get_tls_capabilities(domain, refresh=refresh),
        tls_outcome,
    )
