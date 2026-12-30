"""Offline regression tests for the unexpected-error handler."""

import json
import unittest
from types import SimpleNamespace

from fastapi import FastAPI, Request

from error_handlers import (
    handle_unexpected_error,
    register_exception_handlers,
)


def make_request(with_route=True):
    scope = {
        "type": "http",
        "method": "GET",
        "path": "/api/domain/example.com",
        "query_string": b"token=synthetic-query-value",
        "headers": [],
    }
    if with_route:
        scope["route"] = SimpleNamespace(path="/api/domain/{domain}")
    return Request(scope)


class ErrorHandlerTests(unittest.IsolatedAsyncioTestCase):
    async def test_safe_stack_locations_are_logged_but_response_is_generic(self):
        try:
            raise RuntimeError("synthetic internal error")
        except RuntimeError as error:
            with self.assertLogs("uvicorn.error", level="ERROR") as captured:
                response = await handle_unexpected_error(make_request(), error)

            record = json.loads(captured.records[0].getMessage())
            self.assertEqual(record["exception_type"], "RuntimeError")
            self.assertTrue(record["frames"])
            self.assertEqual(record["event"], "request_failed")

        logged = "\n".join(captured.output)
        self.assertNotIn("synthetic internal error", logged)
        self.assertIn("/api/domain/{domain}", logged)
        self.assertNotIn("/api/domain/example.com", logged)
        self.assertNotIn("synthetic-query-value", logged)

        self.assertEqual(response.status_code, 500)
        body = json.loads(response.body)
        self.assertEqual(body["status"], "error")
        self.assertEqual(body["data"], {})
        self.assertEqual(
            body["error"],
            {
                "code": "INTERNAL_ERROR",
                "message": "Unexpected server error. Please try again later.",
            },
        )
        self.assertIsNone(body["target"])

    async def test_missing_route_is_handled(self):
        with self.assertLogs("uvicorn.error", level="ERROR") as captured:
            response = await handle_unexpected_error(
                make_request(with_route=False),
                RuntimeError("synthetic error"),
            )
        self.assertEqual(response.status_code, 500)
        self.assertIn("unknown route", captured.output[0])


class RegistrationTests(unittest.TestCase):
    def test_exception_handler_is_registered(self):
        app = FastAPI()
        register_exception_handlers(app)
        self.assertIs(
            app.exception_handlers[Exception],
            handle_unexpected_error,
        )


if __name__ == "__main__":
    unittest.main()
