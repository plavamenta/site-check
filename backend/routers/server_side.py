from services.server_side.outcomes import cors_outcome, documents_outcome, headers_outcome, hsts_outcome, tls_outcome
from schemas.api import API_ERROR_RESPONSES, ReportResponse
from services.common.api_result import respond
import re

from fastapi import APIRouter, HTTPException

from services.server_side.security_headers import get_security_headers
from validators import validate_domain
from services.server_side.cors_analysis import get_cors_analysis
from services.server_side.cors_preflight import get_cors_preflight
from services.server_side.hsts_preload import get_hsts_preload
from services.server_side.public_documents import get_public_documents
from services.server_side.tls_capabilities import get_tls_capabilities

router = APIRouter(responses=API_ERROR_RESPONSES, prefix="/api/server-side")


@router.get("/headers/{domain}", response_model=ReportResponse)
def security_headers(
    domain: str,
    refresh: bool = False,
    path: str = "/",
    scheme: str = "https"
):
    domain = validate_domain(domain)

    if scheme not in ("http", "https"):
        raise HTTPException(status_code=400, detail="Only HTTP and HTTPS are supported")

    if (
        len(path) > 2048
        or not path.startswith("/")
        or path.startswith("//")
        or "\\" in path
        or "?" in path
        or "#" in path
        or not path.isascii()
        or any(ord(char) <= 32 or ord(char) == 127 for char in path)
        or re.search(r"%(?![0-9a-fA-F]{2})", path)
    ):
        raise HTTPException(
            status_code=400,
            detail="Invalid or unsupported URL path"
        )

    return respond(f"{scheme}://{domain}{path}", "HTTP response",
                get_security_headers(domain, refresh=refresh, path=path, scheme=scheme), headers_outcome)


@router.get("/cors/{domain}", response_model=ReportResponse)
def cors_analysis(
    domain: str,
    path: str = "/",
    scheme: str = "https",
    refresh: bool = False
):
    domain = validate_domain(domain)

    try:
        data = get_cors_analysis(
            domain,
            path=path,
            scheme=scheme,
            refresh=refresh
        )
        return respond(f"{scheme}://{domain}{path}", "CORS probes", data, cors_outcome)

    except ValueError as error:
        raise HTTPException(
            status_code=400,
            detail="Invalid or unsupported CORS target URL"
        ) from error


@router.get("/cors-preflight/{domain}", response_model=ReportResponse)
def cors_preflight(domain: str, path: str = "/", scheme: str = "https",
                   refresh: bool = False):
    domain = validate_domain(domain)
    try:
        data = get_cors_preflight(domain, path=path, scheme=scheme, refresh=refresh)
        return respond(f"{scheme}://{domain}{path}", "OPTIONS / CORS preflight", data, cors_outcome)
    except ValueError as error:
        raise HTTPException(status_code=400,
                            detail="Invalid or unsupported CORS target URL") from error


@router.get("/hsts-preload/{domain}", response_model=ReportResponse)
def hsts_preload(domain: str, refresh: bool = False):
    domain = validate_domain(domain)
    try:
        return respond(domain, "hstspreload.org", get_hsts_preload(domain, refresh=refresh), hsts_outcome)
    except ValueError as error:
        raise HTTPException(status_code=400, detail="Invalid domain") from error


@router.get("/public-documents/{domain}", response_model=ReportResponse)
def public_documents(domain: str, refresh: bool = False):
    domain = validate_domain(domain)
    return respond(domain, "HTTPS public documents", get_public_documents(domain, refresh=refresh), documents_outcome)


@router.get("/tls-capabilities/{domain}", response_model=ReportResponse)
def tls_capabilities(domain: str, refresh: bool = False):
    domain = validate_domain(domain)
    return respond(domain, "TLS handshake", get_tls_capabilities(domain, refresh=refresh), tls_outcome)
