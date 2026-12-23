import logging

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse

logger = logging.getLogger("uvicorn.error")


async def handle_unexpected_error(request: Request, exc: Exception):
    route = request.scope.get("route")
    route_pattern = getattr(route, "path", "unknown route")

    # Log the route template rather than the raw request URL.
    # Exception tracebacks are for internal logs only; exception messages
    # may contain sensitive details, so avoid exposing or sharing raw logs.
    logger.error(
        "Unhandled backend error: %s %s (%s)",
        request.method,
        route_pattern,
        type(exc).__name__,
        exc_info=exc,
    )

    return JSONResponse(
        status_code=500,
        content={"detail": "Unexpected server error. Please try again later."},
    )


def register_exception_handlers(app: FastAPI):
    app.add_exception_handler(Exception, handle_unexpected_error)
