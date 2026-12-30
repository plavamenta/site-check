import json
import logging
import traceback
from pathlib import Path

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from starlette.exceptions import HTTPException as StarletteHTTPException

from schemas.api import APIStatus as S
from services.common.api_result import response as api_response
from services.common.cancellation import AnalysisCancelled

logger = logging.getLogger("uvicorn.error")


async def handle_unexpected_error(request: Request, exc: Exception):
    route = request.scope.get("route")
    route_pattern = getattr(route, "path", "unknown route")

    # Keep stack locations, but never log exception arguments, raw URLs or input.
    logger.error(
        json.dumps(
            {
                "event": "request_failed",
                "request_id": getattr(request.state, "request_id", None),
                "method": request.method,
                "route": route_pattern,
                "exception_type": type(exc).__name__,
                "frames": [
                    {
                        "file": Path(frame.filename).name,
                        "line": frame.lineno,
                        "function": frame.name,
                    }
                    for frame in traceback.extract_tb(exc.__traceback__)
                ],
            }
        )
    )

    return JSONResponse(
        status_code=500,
        content=api_response(
            None,
            "SiteCheck",
            {},
            S.ERROR,
            cached=False,
            code="INTERNAL_ERROR",
            message="Unexpected server error. Please try again later.",
        ),
    )


async def handle_http_error(request: Request, exc: StarletteHTTPException):
    status = (
        S.RATE_LIMITED
        if exc.status_code == 429
        else S.BLOCKED
        if exc.status_code in {401, 403}
        else S.UNAVAILABLE
        if exc.status_code == 503
        else S.ERROR
    )
    # Never echo raw input, exception traces, or upstream credentials.
    message = (
        exc.detail
        if exc.status_code < 500 and isinstance(exc.detail, str)
        else "The request could not be completed."
    )
    return JSONResponse(
        status_code=exc.status_code,
        headers=exc.headers,
        content=api_response(
            None,
            "SiteCheck",
            {},
            status,
            cached=False,
            code=f"HTTP_{exc.status_code}",
            message=message,
        ),
    )


async def handle_validation_error(request: Request, exc: RequestValidationError):
    return JSONResponse(
        status_code=422,
        content=api_response(
            None,
            "SiteCheck",
            {},
            S.ERROR,
            cached=False,
            code="INVALID_PARAMETERS",
            message="Invalid request parameters.",
        ),
    )


async def handle_cancellation(request: Request, exc: AnalysisCancelled):
    return JSONResponse(
        status_code=503,
        content=api_response(
            None,
            "SiteCheck",
            {},
            S.UNAVAILABLE,
            cached=False,
            code="CANCELLED",
            message="Analysis cancelled.",
        ),
    )


def register_exception_handlers(app: FastAPI):
    app.add_exception_handler(AnalysisCancelled, handle_cancellation)
    app.add_exception_handler(StarletteHTTPException, handle_http_error)
    app.add_exception_handler(RequestValidationError, handle_validation_error)
    app.add_exception_handler(Exception, handle_unexpected_error)
