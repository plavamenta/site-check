from fastapi import APIRouter

from schemas.api import API_ERROR_RESPONSES, APIResponse, BGPData, HostingData
from services.common.api_result import respond
from services.network.bgp_info import get_bgp_info
from services.network.hosting_info import get_network_hosting_info
from services.network.outcomes import bgp_outcome, hosting_outcome
from validators import validate_public_ip

router = APIRouter(
    responses=API_ERROR_RESPONSES, prefix="/api/network", tags=["Network Intelligence"]
)


@router.get(
    "/bgp/{ip}", response_model=APIResponse[BGPData], response_model_exclude_unset=True
)
def bgp_lookup(ip: str):
    ip = validate_public_ip(ip)
    return respond(ip, "RIPEstat", get_bgp_info(ip), bgp_outcome)


@router.get(
    "/hosting/{ip}",
    response_model=APIResponse[HostingData],
    response_model_exclude_unset=True,
)
def hosting_lookup(ip: str):
    ip = validate_public_ip(ip)
    return respond(ip, "IPinfo Lite", get_network_hosting_info(ip), hosting_outcome)
