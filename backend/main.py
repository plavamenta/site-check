from fastapi import FastAPI

from routers import domain, dns, discovery, reputation, server_side

app = FastAPI()


@app.get("/api/status")
def status():
    return {"message": "Backend is working!"}


app.include_router(domain.router)
app.include_router(dns.router)
app.include_router(discovery.router)
app.include_router(reputation.router)
app.include_router(server_side.router)
