"""Protections for the SiteCheck API itself."""

import asyncio
import logging
import os

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse
from starlette.middleware.trustedhost import TrustedHostMiddleware

from schemas.api import APIStatus
from services.common.api_result import response as api_response
from services.common.cancellation import AnalysisCancelled, check_cancelled

LOCAL_HOSTS = "localhost,127.0.0.1,[::1],::1"
# Each analysis may start threads or a subprocess. Extra requests wait their turn.
MAX_CONCURRENT = 8
QUEUE_SECONDS = 60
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
        if (
            enabled("SITECHECK_LOG_REDACT")
            and isinstance(args, tuple)
            and len(args) == 5
        ):
            path, separator, _ = str(args[2]).partition("?")
            if separator:
                record.args = (*args[:2], path + "?REDACTED", *args[3:])
        return True


def refused(status_code, status, code, message):
    body = api_response(
        None, "SiteCheck", {}, status, cached=False, code=code, message=message
    )
    return JSONResponse(body, status_code=status_code)


def protect(app: FastAPI):
    logging.getLogger("uvicorn.access").addFilter(RedactQuery())
    slots = asyncio.Semaphore(MAX_CONCURRENT)

    async def limited(request, call_next):
        if (
            not request.url.path.startswith("/api/")
            or request.url.path == "/api/status"
        ):
            return await call_next(request)
        # Poll only while queued, so a disconnected client does not hold
        # the queue for an entire 60-second admission timeout.
        end = asyncio.get_running_loop().time() + QUEUE_SECONDS
        while True:
            try:
                check_cancelled()
            except AnalysisCancelled:
                return refused(
                    503, APIStatus.UNAVAILABLE, "CANCELLED", "Analysis cancelled."
                )
            left = end - asyncio.get_running_loop().time()
            if left <= 0:
                return refused(
                    503,
                    APIStatus.UNAVAILABLE,
                    "BUSY",
                    "SiteCheck is busy. Try again in a moment.",
                )
            try:
                await asyncio.wait_for(slots.acquire(), min(0.1, left))
                break
            except TimeoutError:
                continue
        try:
            try:
                check_cancelled()
            except AnalysisCancelled:
                return refused(
                    503, APIStatus.UNAVAILABLE, "CANCELLED", "Analysis cancelled."
                )
            return await call_next(request)
        finally:
            slots.release()

    @app.middleware("http")
    async def guard(request: Request, call_next):
        # A page on another site can send requests to a local API even though it
        # cannot read the answers, and each one may spend provider quota.
        if (
            request.url.path.startswith("/api/")
            and request.headers.get("sec-fetch-site") == "cross-site"
        ):
            result = refused(
                403,
                APIStatus.BLOCKED,
                "CROSS_SITE_REQUEST",
                "Requests from other sites are not accepted",
            )
        else:
            result = await limited(request, call_next)
        result.headers.update(HEADERS)
        if not request.url.path.startswith(DOCS_PATHS):
            result.headers["Content-Security-Policy"] = (
                "default-src 'none'; frame-ancestors 'none'"
            )
        return result

    # Added last so it runs first: rejects DNS rebinding before any work.
    hosts = os.getenv("SITECHECK_ALLOWED_HOSTS", "").strip() or LOCAL_HOSTS
    app.add_middleware(
        TrustedHostMiddleware,
        allowed_hosts=[h.strip().lower() for h in hosts.split(",") if h.strip()],
    )
