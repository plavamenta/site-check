from fastapi import APIRouter

from services.network.bgp_info import get_bgp_info
from services.network.hosting_info import get_network_hosting_info
from validators import validate_public_ip


router = APIRouter(prefix="/api/network", tags=["Network Intelligence"])


@router.get("/bgp/{ip}")
def bgp_lookup(ip: str):
    return get_bgp_info(validate_public_ip(ip))


@router.get("/hosting/{ip}")
def hosting_lookup(ip: str):
    return get_network_hosting_info(validate_public_ip(ip))
