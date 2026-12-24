from schemas.api import API_ERROR_RESPONSES, ReportResponse
from services.common.api_result import wrap
from fastapi import APIRouter, HTTPException

from services.client_side.page_analysis import (
    get_page_analysis,
    validate_page_target,
)
from services.discovery.content_discovery import ContentUnavailable
from validators import validate_domain


router = APIRouter(responses=API_ERROR_RESPONSES, prefix="/api/client-side")


@router.get("/{domain}", response_model=ReportResponse)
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

    data = get_page_analysis(
        hostname, path=path, scheme=scheme, refresh=refresh
    )
    return wrap(f"{scheme}://{hostname}{path}", "Static HTML analysis", data, "client")
