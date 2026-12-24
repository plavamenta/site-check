import re

from fastapi import APIRouter, HTTPException

from services.server_side.security_headers import get_security_headers
from validators import validate_domain
from services.server_side.cors_analysis import get_cors_analysis
from services.server_side.hsts_preload import get_hsts_preload
from services.server_side.public_documents import get_public_documents
from services.server_side.tls_capabilities import get_tls_capabilities

router = APIRouter(prefix="/api/server-side")


@router.get("/headers/{domain}")
def security_headers(
    domain: str,
    refresh: bool = False,
    path: str = "/"
):
    domain = validate_domain(domain)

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

    return get_security_headers(domain, refresh=refresh, path=path)


@router.get("/cors/{domain}")
def cors_analysis(
    domain: str,
    path: str = "/",
    scheme: str = "https",
    refresh: bool = False
):
    domain = validate_domain(domain)

    try:
        return get_cors_analysis(
            domain,
            path=path,
            scheme=scheme,
            refresh=refresh
        )

    except ValueError as error:
        raise HTTPException(
            status_code=400,
            detail="Invalid or unsupported CORS target URL"
        ) from error


@router.get("/hsts-preload/{domain}")
def hsts_preload(domain: str, refresh: bool = False):
    domain = validate_domain(domain)
    try:
        return get_hsts_preload(domain, refresh=refresh)
    except ValueError as error:
        raise HTTPException(status_code=400, detail="Invalid domain") from error


@router.get("/public-documents/{domain}")
def public_documents(domain: str, refresh: bool = False):
    return get_public_documents(validate_domain(domain), refresh=refresh)


@router.get("/tls-capabilities/{domain}")
def tls_capabilities(domain: str, refresh: bool = False):
    return get_tls_capabilities(validate_domain(domain), refresh=refresh)
