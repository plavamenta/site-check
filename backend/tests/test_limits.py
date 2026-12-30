"""Bounds on what one lookup, or many at once, may consume."""

import ast
import asyncio
import gzip
import subprocess
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from threading import Thread

import pytest
import requests
from fastapi import FastAPI

import security
from services.common import provider_http

BACKEND = Path(__file__).resolve().parents[1]


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        body = b"x" * int(self.path.rsplit("/", 1)[1])
        compressed = self.path.startswith("/gzip/")
        if compressed:
            body = gzip.compress(body)
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        if compressed:
            self.send_header("Content-Encoding", "gzip")
        self.end_headers()
        try:
            self.wfile.write(body)
        except (BrokenPipeError, ConnectionResetError):
            pass


@pytest.fixture
def server(monkeypatch):
    for name in ("HTTP_PROXY", "http_proxy", "ALL_PROXY", "all_proxy"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setattr(provider_http, "MAX_RESPONSE_BYTES", 1000)
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    httpd.handle_error = lambda *args: None
    Thread(target=httpd.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{httpd.server_port}"
    httpd.shutdown()
    httpd.server_close()


def test_provider_response_within_the_limit_is_returned_whole(server):
    assert provider_http.get(server + "/plain/1000", timeout=2).content == b"x" * 1000


@pytest.mark.parametrize("path", ["/plain/1001", "/gzip/500000"])
def test_oversized_provider_response_is_refused(server, path):
    with pytest.raises(requests.RequestException):
        provider_http.get(server + path, timeout=2)


def test_providers_never_follow_redirects():
    """Custom API key headers would be forwarded to whatever host a redirect names."""
    calls = []
    for source in (BACKEND / "services").rglob("*.py"):
        for node in ast.walk(ast.parse(source.read_text(encoding="utf-8"))):
            if (
                isinstance(node, ast.Call)
                and isinstance(node.func, ast.Attribute)
                and isinstance(node.func.value, ast.Name)
                and node.func.value.id == "provider_http"
            ):
                value = next(
                    (k.value for k in node.keywords if k.arg == "allow_redirects"), None
                )
                calls.append(
                    (
                        source.name,
                        isinstance(value, ast.Constant) and value.value is False,
                    )
                )
    assert len(calls) >= 10
    assert all(safe for _, safe in calls), calls


def busy_app(monkeypatch, limit, queue_seconds):
    monkeypatch.setattr(security, "MAX_CONCURRENT", limit)
    monkeypatch.setattr(security, "QUEUE_SECONDS", queue_seconds)
    app = FastAPI()
    security.protect(app)
    state = {"running": 0, "peak": 0}

    @app.get("/api/slow")
    async def slow():
        state["running"] += 1
        state["peak"] = max(state["peak"], state["running"])
        await asyncio.sleep(0.05)
        state["running"] -= 1
        return {}

    app.get("/api/status")(lambda: {})
    return app, state


async def get(app, path):
    messages = []

    async def receive():
        return {"type": "http.request", "body": b"", "more_body": False}

    async def send(message):
        messages.append(message)

    await app(
        {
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
            "headers": [(b"host", b"localhost")],
        },
        receive,
        send,
    )
    return messages[0]["status"]


def test_extra_requests_wait_for_a_free_slot(monkeypatch):
    app, state = busy_app(monkeypatch, 2, 5)

    async def run():
        return await asyncio.gather(*(get(app, "/api/slow") for _ in range(6)))

    assert asyncio.run(run()) == [200] * 6
    assert state["peak"] == 2


def test_a_full_queue_gives_up_but_status_still_answers(monkeypatch):
    app, _ = busy_app(monkeypatch, 1, 0.01)

    async def run():
        return await asyncio.gather(
            get(app, "/api/slow"), get(app, "/api/slow"), get(app, "/api/status")
        )

    assert asyncio.run(run()) == [200, 503, 200]


def allocate(limit_mb, size_mb):
    code = (
        "from services.common.worker_limits import limit_memory\n"
        f"limit_memory({limit_mb} * 1024 * 1024)\n"
        f"bytearray({size_mb} * 1024 * 1024)\n"
        "print('allocated')\n"
    )
    return subprocess.run(
        [sys.executable, "-c", code],
        cwd=BACKEND,
        capture_output=True,
        text=True,
        timeout=30,
    )


@pytest.mark.skipif(
    not sys.platform.startswith("linux"), reason="RLIMIT_DATA is enforced on Linux"
)
def test_worker_memory_limit_stops_a_large_allocation():
    assert allocate(1024, 200).stdout.strip() == "allocated"
    stopped = allocate(128, 200)
    assert stopped.returncode != 0 and "allocated" not in stopped.stdout


def test_every_python_worker_limits_its_memory():
    workers = [
        source
        for source in (BACKEND / "services").rglob("*.py")
        if 'if __name__ == "__main__":' in source.read_text(encoding="utf-8")
    ]
    assert len(workers) >= 4
    for source in workers:
        assert 'if __name__ == "__main__":\n    limit_memory()' in source.read_text(
            encoding="utf-8"
        ), source.name
