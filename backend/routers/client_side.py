from fastapi import APIRouter, HTTPException

from services.client_side.page_analysis import (
    get_page_analysis,
    validate_page_target,
)
from services.discovery.content_discovery import ContentUnavailable
from validators import validate_domain


router = APIRouter(prefix="/api/client-side")


@router.get("/{domain}")
def client_side_analysis(
    domain: str,
    path: str = "/",
    scheme: str = "https",
    refresh: bool = False,
):
    hostname = validate_domain(domain)
    try:
        validate_page_target(hostname, path, scheme)
    except (ValueError, ContentUnavailable) as error:
        raise HTTPException(
            status_code=400,
            detail="Invalid or unsupported page target",
        ) from error

    return get_page_analysis(
        hostname, path=path, scheme=scheme, refresh=refresh
    )
