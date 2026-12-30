"""Protections for the SiteCheck API itself."""
import logging
import os

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse
from starlette.middleware.trustedhost import TrustedHostMiddleware

from schemas.api import APIStatus
from services.common.api_result import response as api_response

LOCAL_HOSTS = "localhost,127.0.0.1,[::1],::1"
# Swagger UI loads its assets from a CDN, so it cannot use the strict policy.
DOCS_PATHS = ("/docs", "/redoc")
HEADERS = {
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Cross-Origin-Resource-Policy": "same-origin",
}


def enabled(name):
    return os.getenv(name, "").strip().lower() in {"1", "true", "yes"}


class RedactQuery(logging.Filter):
    """Hide query strings in the access log, only when SITECHECK_LOG_REDACT is set.

    Analysis results and reports are never affected.
    """

    def filter(self, record):
        args = record.args
        if enabled("SITECHECK_LOG_REDACT") and isinstance(args, tuple) and len(args) == 5:
            path, separator, _ = str(args[2]).partition("?")
            if separator:
                record.args = (*args[:2], path + "?REDACTED", *args[3:])
        return True


def protect(app: FastAPI):
    logging.getLogger("uvicorn.access").addFilter(RedactQuery())

    @app.middleware("http")
    async def guard(request: Request, call_next):
        # A page on another site can send requests to a local API even though it
        # cannot read the answers, and each one may spend provider quota.
        if (request.url.path.startswith("/api/")
                and request.headers.get("sec-fetch-site") == "cross-site"):
            body = api_response(None, "SiteCheck", {}, APIStatus.BLOCKED, cached=False,
                                code="CROSS_SITE_REQUEST",
                                message="Requests from other sites are not accepted")
            result = JSONResponse(body, status_code=403)
        else:
            result = await call_next(request)
        result.headers.update(HEADERS)
        if not request.url.path.startswith(DOCS_PATHS):
            result.headers["Content-Security-Policy"] = "default-src 'none'; frame-ancestors 'none'"
        return result

    # Added last so it runs first: rejects DNS rebinding before any work.
    hosts = os.getenv("SITECHECK_ALLOWED_HOSTS", "").strip() or LOCAL_HOSTS
    app.add_middleware(TrustedHostMiddleware,
                       allowed_hosts=[h.strip().lower() for h in hosts.split(",") if h.strip()])
