"""Protections for the API and its analysis subprocesses."""

import ast
import asyncio
import logging
import sys
from pathlib import Path

from fastapi import FastAPI

from security import RedactQuery, protect
from services.common import process_runner

BACKEND = Path(__file__).resolve().parents[1]


def call(app, path="/api/ping", **headers):
    messages = []
    headers = {"host": "localhost:8000", **headers}

    async def receive():
        return {"type": "http.request", "body": b"", "more_body": False}

    async def send(message):
        messages.append(message)

    scope = {
        "type": "http",
        "asgi": {"version": "3.0"},
        "http_version": "1.1",
        "method": "GET",
        "scheme": "http",
        "path": path,
        "raw_path": path.encode(),
        "query_string": b"",
        "root_path": "",
        "server": ("127.0.0.1", 8000),
        "client": ("127.0.0.1", 1),
        "headers": [
            (k.replace("_", "-").encode(), v.encode()) for k, v in headers.items()
        ],
    }
    asyncio.run(app(scope, receive, send))
    start = messages[0]
    return start["status"], {k.decode(): v.decode() for k, v in start["headers"]}


def guarded(monkeypatch, hosts=""):
    monkeypatch.setenv("SITECHECK_ALLOWED_HOSTS", hosts)
    app = FastAPI()
    protect(app)
    reached = []
    app.get("/api/ping")(lambda: reached.append(True) or {})
    return app, reached


def test_local_hosts_are_accepted_and_foreign_hosts_rejected(monkeypatch):
    app, reached = guarded(monkeypatch)
    for host in ("localhost:8000", "127.0.0.1:8000", "[::1]:8000"):
        assert call(app, host=host)[0] == 200, host
    reached.clear()
    for host in ("evil.example", "localhost.evil.example", "127.0.0.1.nip.io"):
        assert call(app, host=host)[0] == 400, host
    assert not reached


def test_allowed_hosts_can_be_configured(monkeypatch):
    app, _ = guarded(monkeypatch, "sitecheck.example")
    assert call(app, host="sitecheck.example")[0] == 200
    assert call(app, host="localhost")[0] == 400


def test_requests_from_other_sites_never_reach_a_route(monkeypatch):
    app, reached = guarded(monkeypatch)
    assert call(app, sec_fetch_site="cross-site")[0] == 403
    assert not reached
    for site in ("same-origin", "same-site", "none"):
        assert call(app, sec_fetch_site=site)[0] == 200, site


def test_api_responses_carry_security_headers(monkeypatch):
    app, _ = guarded(monkeypatch)
    headers = call(app)[1]
    assert headers["x-content-type-options"] == "nosniff"
    assert headers["x-frame-options"] == "DENY"
    assert "default-src 'none'" in headers["content-security-policy"]
    assert "content-security-policy" not in call(app, path="/docs")[1]


def access_record(path):
    return logging.LogRecord(
        "uvicorn.access",
        logging.INFO,
        "",
        0,
        '%s - "%s %s HTTP/%s" %d',
        ("127.0.0.1:1", "GET", path, "1.1", 200),
        None,
    )


def test_access_log_keeps_full_urls_unless_redaction_is_enabled(monkeypatch):
    path = "/api/client-side/example.com?path=%2Freset%2Ftoken123&scheme=https"
    monkeypatch.delenv("SITECHECK_LOG_REDACT", raising=False)
    record = access_record(path)
    assert RedactQuery().filter(record) and "token123" in record.getMessage()
    monkeypatch.setenv("SITECHECK_LOG_REDACT", "1")
    record = access_record(path)
    assert RedactQuery().filter(record)
    assert "token123" not in record.getMessage()
    assert "/api/client-side/example.com?REDACTED" in record.getMessage()


def test_provider_keys_do_not_reach_a_subprocess(monkeypatch):
    for name in ("VIRUSTOTAL_API_KEY", "IPINFO_TOKEN", "SOME_FUTURE_SECRET"):
        monkeypatch.setenv(name, "must-not-leak")
    child = process_runner.run_process(
        [sys.executable, "-c", "import os; print(*os.environ.values())"], timeout=5
    )
    assert child.returncode == 0
    assert "must-not-leak" not in child.stdout


def test_every_service_subprocess_uses_the_reduced_environment():
    """A new worker that forgets env=worker_env() would inherit every key."""
    calls = []
    for source in (BACKEND / "services").rglob("*.py"):
        for node in ast.walk(ast.parse(source.read_text(encoding="utf-8"))):
            if (
                isinstance(node, ast.Call)
                and isinstance(node.func, ast.Attribute)
                and isinstance(node.func.value, ast.Name)
                and node.func.value.id == "subprocess"
                and node.func.attr
                in {
                    "Popen",
                    "run",
                    "call",
                    "check_call",
                    "check_output",
                    "getoutput",
                    "getstatusoutput",
                }
            ):
                env = next((k.value for k in node.keywords if k.arg == "env"), None)
                calls.append(
                    (
                        source.name,
                        isinstance(env, ast.Call)
                        and getattr(env.func, "id", "") == "worker_env",
                    )
                )
    assert calls == [("process_runner.py", True)], calls
