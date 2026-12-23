from fastapi import FastAPI
from pathlib import Path
from dotenv import load_dotenv

load_dotenv(
    Path(__file__).resolve().parent / ".env",
    override=False
)

from routers import domain, dns, discovery, reputation, server_side, client_side, network

from error_handlers import register_exception_handlers

app = FastAPI()

register_exception_handlers(app)


@app.get("/api/status")
def status():
    return {"message": "Backend is working!"}


app.include_router(domain.router)
app.include_router(dns.router)
app.include_router(discovery.router)
app.include_router(reputation.router)
app.include_router(server_side.router)
app.include_router(client_side.router)
app.include_router(network.router)
