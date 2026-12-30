from fastapi import APIRouter, HTTPException

from schemas.api import API_ERROR_RESPONSES, APIResponse
from schemas.ioc_reputation import IOCReputationData, IOCReputationRequest
from schemas.script_inventory import ScriptInventoryData
from services.client_side.page_analysis import validate_page_target
from services.common.api_result import response
from services.common.document_fetch import ContentUnavailable
from services.threat_hunting import ioc_reputation
from services.threat_hunting.script_inventory import SOURCE, get_script_inventory
from validators import WebScheme, validate_domain

router = APIRouter(prefix="/api/threat-hunting", responses=API_ERROR_RESPONSES)


@router.get("/scripts/{domain}", response_model=APIResponse[ScriptInventoryData])
def script_inventory(
    domain: str,
    path: str = "/",
    scheme: WebScheme = "https",
    include_third_party: bool = False,
    refresh: bool = False,
):
    hostname = validate_domain(domain)
    try:
        target = validate_page_target(hostname, path, scheme)
    except (ValueError, ContentUnavailable) as exc:
        raise HTTPException(400, "Invalid or unsupported page target") from exc
    report = get_script_inventory(hostname, path, scheme, include_third_party, refresh)
    report = {
        **report,
        "ioc_reputation": ioc_reputation.create_snapshot(
            hostname, report.get("ioc"), report["scripts"]
        ),
    }
    return response(
        target,
        SOURCE,
        report,
        report["status"],
        warnings=report["warnings"],
        message=report["error"],
    )


@router.post("/ioc-reputation/{domain}", response_model=APIResponse[IOCReputationData])
def check_ioc_reputation(domain: str, selection: IOCReputationRequest):
    hostname = validate_domain(domain)
    snapshot = ioc_reputation.get_snapshot(selection.snapshot_id)
    if not snapshot or snapshot["hostname"] != hostname:
        raise HTTPException(
            409, "IOC snapshot expired or changed. Run script collection again."
        )
    entry = snapshot["allowed"].get(selection.indicator_id)
    if entry is None or selection.provider not in entry["providers"]:
        raise HTTPException(
            400, "Indicator or provider is not eligible for this lookup."
        )
    return ioc_reputation.lookup(
        selection.snapshot_id, entry, selection.provider, selection.refresh
    )
