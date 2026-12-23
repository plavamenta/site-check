from fastapi import APIRouter

from services.client_side.page_analysis import get_page_analysis
from validators import validate_domain


router = APIRouter(prefix="/api/client-side")


@router.get("/{domain}")
def client_side_analysis(domain: str):
    return get_page_analysis(validate_domain(domain))
