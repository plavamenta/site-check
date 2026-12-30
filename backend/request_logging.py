"""Structured request diagnostics without target URLs or provider secrets."""

import json
import logging
from time import monotonic
from uuid import uuid4

from starlette.requests import Request

from error_handlers import handle_unexpected_error
from security import DOCS_PATHS, HEADERS

logger = logging.getLogger("uvicorn.error")


class RequestLogMiddleware:
    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            return await self.app(scope, receive, send)

        request_id = uuid4().hex
        scope.setdefault("state", {})["request_id"] = request_id
        start = monotonic()
        status = None

        async def send_with_id(message):
            nonlocal status
            if message["type"] == "http.response.start":
                status = message["status"]
                headers = [
                    (k, v)
                    for k, v in message.get("headers", [])
                    if k.lower() != b"x-request-id"
                ]
                message = {
                    **message,
                    "headers": [
                        *headers,
                        (b"x-request-id", request_id.encode("ascii")),
                    ],
                }
            await send(message)

        try:
            await self.app(scope, receive, send_with_id)
        except Exception as exc:
            if status is not None:
                # A streaming response has started; a replacement would violate ASGI.
                raise
            result = await handle_unexpected_error(Request(scope), exc)
            result.headers.update(HEADERS)
            if not scope["path"].startswith(DOCS_PATHS):
                result.headers["Content-Security-Policy"] = (
                    "default-src 'none'; frame-ancestors 'none'"
                )
            await result(scope, receive, send_with_id)
        finally:
            logger.info(
                json.dumps(
                    {
                        "event": "request_completed",
                        "request_id": request_id,
                        "method": scope["method"],
                        "route": getattr(scope.get("route"), "path", "unknown route"),
                        "status": status,
                        "duration_ms": round((monotonic() - start) * 1000, 2),
                    }
                )
            )
