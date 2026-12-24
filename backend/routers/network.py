from schemas.api import API_ERROR_RESPONSES, ReportResponse
from services.common.api_result import wrap
from fastapi import APIRouter

from services.network.bgp_info import get_bgp_info
from services.network.hosting_info import get_network_hosting_info
from validators import validate_public_ip


router = APIRouter(responses=API_ERROR_RESPONSES, prefix="/api/network", tags=["Network Intelligence"])


@router.get("/bgp/{ip}", response_model=ReportResponse)
def bgp_lookup(ip: str):
    ip = validate_public_ip(ip)
    return wrap(ip, "RIPEstat", get_bgp_info(ip), "bgp")


@router.get("/hosting/{ip}", response_model=ReportResponse)
def hosting_lookup(ip: str):
    ip = validate_public_ip(ip)
    return wrap(ip, "IPinfo Lite", get_network_hosting_info(ip), "hosting")
