from services.client_side.outcomes import client_outcome
from schemas.api import API_ERROR_RESPONSES, ReportResponse
from services.common.api_result import respond, response
from fastapi import APIRouter, HTTPException

from services.client_side.page_analysis import (
    get_page_analysis,
    validate_page_target,
)
from services.discovery.content_discovery import ContentUnavailable
from validators import validate_domain
from services.client_side.resource_analysis import get_resource_analysis, SOURCE as RESOURCE_SOURCE


router = APIRouter(responses=API_ERROR_RESPONSES, prefix="/api/client-side")


@router.get("/resources/{domain}", response_model=ReportResponse)
def resource_analysis(domain: str, path: str = "/", scheme: str = "https",
                      include_third_party: bool = False, lookup_advisories: bool = False,
                      refresh: bool = False):
    hostname = validate_domain(domain)
    try:
        target = validate_page_target(hostname, path, scheme)
    except (ValueError, ContentUnavailable) as error:
        raise HTTPException(400, "Invalid or unsupported page target") from error
    report = get_resource_analysis(hostname, path, scheme, include_third_party, lookup_advisories, refresh)
    return response(target, RESOURCE_SOURCE, report, report["status"], warnings=report["warnings"],
                    message=report["error"], checked_at=report["checked_at"], cached=report.get("cached"))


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
    return respond(f"{scheme}://{hostname}{path}", "Static HTML analysis", data, client_outcome)
