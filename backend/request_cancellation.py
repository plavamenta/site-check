"""Observe ASGI disconnects without consuming the application's request body."""

import asyncio
from contextlib import suppress

from services.common.cancellation import CancellationToken, cancellation_scope


class RequestCancellationMiddleware:
    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http" or not scope["path"].startswith("/api/"):
            return await self.app(scope, receive, send)

        token = CancellationToken()
        messages = asyncio.Queue(maxsize=1)
        finished = False

        async def watch():
            while True:
                message = await receive()
                if message["type"] == "http.disconnect":
                    if not finished:
                        token.cancel()
                    await messages.put(message)
                    return
                await messages.put(message)

        async def forwarded_receive():
            # ASGI permits repeated reads after a disconnect.
            if watcher.done() and messages.empty():
                return {"type": "http.disconnect"}
            return await messages.get()

        async def forwarded_send(message):
            nonlocal finished
            if message["type"] == "http.response.body" and not message.get(
                "more_body", False
            ):
                finished = True
            await send(message)

        with cancellation_scope(token):
            watcher = asyncio.create_task(watch())
            try:
                await self.app(scope, forwarded_receive, forwarded_send)
            except asyncio.CancelledError:
                token.cancel()
                raise
            finally:
                watcher.cancel()
                with suppress(asyncio.CancelledError):
                    await watcher
