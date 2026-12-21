import re

from fastapi import APIRouter, HTTPException

from services.server_side.security_headers import get_security_headers
from validators import validate_domain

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
