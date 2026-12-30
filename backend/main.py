from pathlib import Path

from dotenv import load_dotenv
from fastapi import FastAPI

# Load configuration before importing application modules.
load_dotenv(Path(__file__).resolve().parent / ".env", override=False)

from error_handlers import register_exception_handlers
from request_cancellation import RequestCancellationMiddleware
from request_logging import RequestLogMiddleware
from routers import (
    client_side,
    discovery,
    dns,
    domain,
    network,
    reputation,
    server_side,
    threat_hunting,
)
from schemas.api import API_ERROR_RESPONSES, APIResponse, HealthData
from security import protect
from services.common.api_result import response

app = FastAPI()

register_exception_handlers(app)
protect(app)
app.add_middleware(RequestCancellationMiddleware)
app.add_middleware(RequestLogMiddleware)


@app.get(
    "/api/status", response_model=APIResponse[HealthData], responses=API_ERROR_RESPONSES
)
def status():
    return response(None, "SiteCheck", {"message": "Backend is working!"}, cached=False)


app.include_router(domain.router)
app.include_router(dns.router)
app.include_router(discovery.router)
app.include_router(reputation.router)
app.include_router(server_side.router)
app.include_router(client_side.router)
app.include_router(network.router)

app.include_router(threat_hunting.router)
