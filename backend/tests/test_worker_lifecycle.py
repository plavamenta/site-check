"""Offline regressions for real subprocess cleanup and shared request cancellation."""

import asyncio
import json
import os
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from threading import Event
from time import monotonic, sleep

import pytest
from fastapi import FastAPI

import security
from error_handlers import register_exception_handlers
from request_cancellation import RequestCancellationMiddleware
from services.client_side import page_analysis
from services.common import process_runner
from services.common.cancellation import (
    AnalysisCancelled,
    CancellationToken,
    SharedCancellation,
    cancellation_scope,
    check_cancelled,
)
from services.common.ttl_cache import TTLCache


def wait_until(predicate, timeout=5):
    end = monotonic() + timeout
    while not predicate():
        assert monotonic() < end, "Timed out waiting for test synchronization"
        sleep(0.01)


def run_for(token, function):
    with cancellation_scope(token):
        return function()


def sleeper(pid_file):
    return [
        sys.executable,
        "-c",
        "import os,sys,time; from pathlib import Path; "
        "Path(sys.argv[1]).write_text(str(os.getpid())); time.sleep(30)",
        str(pid_file),
    ]


def assert_reaped(pid):
    if os.name == "posix":
        with pytest.raises(ProcessLookupError):
            os.kill(pid, 0)


def test_worker_timeout_terminates_and_reaps(tmp_path):
    pid_file = tmp_path / "pid"
    with pytest.raises(subprocess.TimeoutExpired):
        process_runner.run_process(sleeper(pid_file), timeout=1)
    assert_reaped(int(pid_file.read_text()))


def test_cancellation_terminates_and_reaps_running_worker(tmp_path):
    pid_file = tmp_path / "pid"
    token = CancellationToken()
    with ThreadPoolExecutor(max_workers=1) as pool:
        result = pool.submit(
            run_for,
            token,
            lambda: process_runner.run_process(sleeper(pid_file), timeout=30),
        )
        try:
            wait_until(pid_file.exists)
        finally:
            token.cancel()
        with pytest.raises(AnalysisCancelled):
            result.result(timeout=3)
    assert_reaped(int(pid_file.read_text()))


@pytest.mark.skipif(os.name != "posix", reason="POSIX process groups")
def test_timeout_terminates_descendant_even_if_parent_exited(tmp_path):
    # A child holds the parent's stdout pipe open. Timeout must kill the
    # entire process group rather than hanging while draining the pipe.
    child_pid = tmp_path / "child"
    child = "import os,sys,time; from pathlib import Path; Path(sys.argv[1]).write_text(str(os.getpid())); time.sleep(30)"
    parent = "import subprocess,sys; subprocess.Popen([sys.executable, '-c', sys.argv[1], sys.argv[2]])"
    with pytest.raises(subprocess.TimeoutExpired):
        process_runner.run_process(
            [sys.executable, "-c", parent, child, str(child_pid)], timeout=1
        )
    pid = int(child_pid.read_text())

    def stopped():
        try:
            os.kill(pid, 0)
        except ProcessLookupError:
            return True
        # In containers PID 1 may not immediately reap orphaned zombies.
        stat = Path(f"/proc/{pid}/stat")
        try:
            return stat.read_text().split(") ", 1)[1].startswith("Z")
        except FileNotFoundError:
            return sys.platform.startswith("linux")

    wait_until(stopped)


def test_pre_cancelled_worker_does_not_spawn(monkeypatch):
    token = CancellationToken()
    token.cancel()
    monkeypatch.setattr(
        process_runner.subprocess,
        "Popen",
        lambda *args, **kwargs: pytest.fail("Started cancelled process"),
    )
    with pytest.raises(AnalysisCancelled), cancellation_scope(token):
        process_runner.run_process([sys.executable, "-c", "pass"], timeout=1)


def test_worker_frames_are_validated_and_last_frame_is_authoritative():
    def result(stdout, exit_code=0):
        return process_runner.worker_result(
            subprocess.CompletedProcess([], exit_code, stdout, ""), "RESULT:"
        )

    assert result(
        'noise\nRESULT:{"data":{"old":1},"failure":null}\nRESULT:{"data":{"new":2},"failure":null}'
    ) == {"new": 2}
    assert result("RESULT:[1]") is None
    assert result('RESULT:{"data":{"ok":1},"failure":null}', 1) is None
    with pytest.raises(ValueError):
        result('RESULT:{"data":{"old":1},"failure":null}\nRESULT:not-json')


def test_cancellation_releases_analysis_slot(monkeypatch):
    token = CancellationToken()
    token.cancel()
    with pytest.raises(AnalysisCancelled), cancellation_scope(token):
        page_analysis.run_worker("example.com")
    assert page_analysis.WORKERS.acquire(blocking=False)
    try:
        assert page_analysis.WORKERS.acquire(blocking=False)
        page_analysis.WORKERS.release()
    finally:
        page_analysis.WORKERS.release()


@pytest.mark.parametrize(
    "cancel_owner,cancel_waiter", [(True, False), (False, True), (True, True)]
)
def test_shared_cache_cancels_only_after_last_client_disconnects(
    monkeypatch, cancel_owner, cancel_waiter
):
    cache = TTLCache(ttl=60, max_entries=4, cacheable=lambda _: True)
    owner_token, waiter_token = CancellationToken(), CancellationToken()
    started, subscribed, finish = Event(), Event(), Event()
    original = SharedCancellation.subscribe

    def observe(self, token):
        result = original(self, token)
        if token is waiter_token:
            subscribed.set()
        return result

    monkeypatch.setattr(SharedCancellation, "subscribe", observe)

    def fetch():
        started.set()
        while not finish.wait(0.01):
            check_cancelled()
        check_cancelled()
        return {"value": 42}

    with ThreadPoolExecutor(max_workers=2) as pool:
        owner = pool.submit(
            run_for, owner_token, lambda: cache.get_or_fetch("key", fetch)
        )
        try:
            assert started.wait(3)
            waiter = pool.submit(
                run_for,
                waiter_token,
                lambda: cache.get_or_fetch(
                    "key", lambda: pytest.fail("Duplicated coalesced work")
                ),
            )
            assert subscribed.wait(3)
            if cancel_owner:
                owner_token.cancel()
            if cancel_waiter:
                waiter_token.cancel()
            if cancel_owner and cancel_waiter:
                for task in (owner, waiter):
                    with pytest.raises(AnalysisCancelled):
                        task.result(timeout=3)
                assert cache.get_if_present("key") is None
            else:
                # The operation still belongs to the connected caller.
                if cancel_waiter:
                    with pytest.raises(AnalysisCancelled):
                        waiter.result(timeout=3)
                    assert not owner.done()
        finally:
            finish.set()

        if not (cancel_owner and cancel_waiter):
            cancelled, connected = (owner, waiter) if cancel_owner else (waiter, owner)
            with pytest.raises(AnalysisCancelled):
                cancelled.result(timeout=3)
            assert connected.result(timeout=3) == {"value": 42, "cached": False}
            assert cache.get_if_present("key") == {"value": 42, "cached": True}
        else:
            assert cache.get_or_fetch("key", lambda: {"value": 43}) == {
                "value": 43,
                "cached": False,
            }


def test_late_join_retries_abandoned_operation(monkeypatch):
    cache = TTLCache(ttl=60, max_entries=4, cacheable=lambda _: True)
    token = CancellationToken()
    started, cancelled, cleanup, late_join = Event(), Event(), Event(), Event()
    original = SharedCancellation.subscribe

    def observe(self, subscriber):
        result = original(self, subscriber)
        if result is None:
            late_join.set()
        return result

    monkeypatch.setattr(SharedCancellation, "subscribe", observe)

    def fetch():
        started.set()
        try:
            wait_until(token.cancelled)
            check_cancelled()
        except AnalysisCancelled:
            cancelled.set()
            assert cleanup.wait(3)
            raise

    with ThreadPoolExecutor(max_workers=2) as pool:
        owner = pool.submit(run_for, token, lambda: cache.get_or_fetch("x", fetch))
        try:
            assert started.wait(3)
            token.cancel()
            assert cancelled.wait(3)
            late = pool.submit(cache.get_or_fetch, "x", lambda: {"value": 7})
            assert late_join.wait(3)
        finally:
            cleanup.set()
        with pytest.raises(AnalysisCancelled):
            owner.result(timeout=3)
        assert late.result(timeout=3) == {"value": 7, "cached": False}


async def asgi_request(app, path, disconnect, *, chunks=(), method="GET"):
    chunks = list(chunks) or [b""]
    messages = []
    finished = asyncio.Event()

    async def receive():
        if chunks:
            body = chunks.pop(0)
            return {"type": "http.request", "body": body, "more_body": bool(chunks)}
        # A real ASGI server reports disconnect after the response completes,
        # or sooner if the client explicitly closes the connection.
        tasks = [asyncio.create_task(event.wait()) for event in (disconnect, finished)]
        try:
            await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
        finally:
            for task in tasks:
                task.cancel()
            await asyncio.gather(*tasks, return_exceptions=True)
        return {"type": "http.disconnect"}

    async def send(message):
        messages.append(message)
        if message["type"] == "http.response.body" and not message.get(
            "more_body", False
        ):
            finished.set()

    await app(
        {
            "type": "http",
            "asgi": {"version": "3.0"},
            "http_version": "1.1",
            "method": method,
            "scheme": "http",
            "path": path,
            "raw_path": path.encode(),
            "query_string": b"",
            "root_path": "",
            "server": ("localhost", 80),
            "client": ("127.0.0.1", 1),
            "headers": [
                (b"host", b"localhost"),
                (b"content-type", b"application/json"),
            ],
        },
        receive,
        send,
    )
    return messages


def make_app():
    app = FastAPI()
    register_exception_handlers(app)
    security.protect(app)
    app.add_middleware(RequestCancellationMiddleware)
    return app


def test_real_disconnect_cancels_worker_and_releases_request_slot(
    tmp_path, monkeypatch
):
    monkeypatch.setattr(security, "MAX_CONCURRENT", 1)
    app = make_app()
    pid_file = tmp_path / "pid"

    @app.get("/api/slow")
    def slow():
        process_runner.run_process(sleeper(pid_file), timeout=30)
        pytest.fail("Cancelled worker finished normally")

    @app.get("/api/next")
    def next_request():
        return {"ok": True}

    async def run():
        disconnect = asyncio.Event()
        request = asyncio.create_task(asgi_request(app, "/api/slow", disconnect))
        try:
            end = monotonic() + 5
            while not pid_file.exists():
                assert monotonic() < end
                await asyncio.sleep(0.01)
        finally:
            disconnect.set()
        await asyncio.wait_for(request, 4)
        assert_reaped(int(pid_file.read_text()))
        response = await asyncio.wait_for(
            asgi_request(app, "/api/next", asyncio.Event()), 2
        )
        assert response[0]["status"] == 200

    asyncio.run(run())


def test_disconnect_middleware_preserves_chunked_post_body():
    app = make_app()

    @app.post("/api/echo")
    def echo(body: dict):
        return body

    async def run():
        messages = await asgi_request(
            app,
            "/api/echo",
            asyncio.Event(),
            method="POST",
            chunks=[b'{"host', b'":"example.com"}'],
        )
        assert messages[0]["status"] == 200
        assert json.loads(b"".join(m.get("body", b"") for m in messages)) == {
            "host": "example.com"
        }

    asyncio.run(run())


def test_executor_does_not_start_queued_lookup_after_cancellation():
    from services.common.cancellation import AnalysisExecutor

    token = CancellationToken()
    running, release = Event(), Event()

    def first():
        running.set()
        assert release.wait(3)

    with cancellation_scope(token), AnalysisExecutor(max_workers=1) as pool:
        active = pool.submit(first)
        try:
            assert running.wait(3)
            queued = pool.submit(lambda: pytest.fail("Disconnected lookup started"))
            token.cancel()
        finally:
            release.set()
        for task in (active, queued):
            with pytest.raises(AnalysisCancelled):
                task.result(timeout=3)


def test_disconnected_queued_api_request_does_not_start_analysis(monkeypatch):
    monkeypatch.setattr(security, "MAX_CONCURRENT", 1)
    app = make_app()

    async def run():
        started, release, disconnect = asyncio.Event(), asyncio.Event(), asyncio.Event()

        @app.get("/api/occupy")
        async def occupy():
            started.set()
            await release.wait()
            return {}

        @app.get("/api/queued")
        def queued():
            pytest.fail("Disconnected queued request started")

        first = asyncio.create_task(asgi_request(app, "/api/occupy", asyncio.Event()))
        await asyncio.wait_for(started.wait(), 2)
        waiting = asyncio.create_task(asgi_request(app, "/api/queued", disconnect))
        try:
            await asyncio.sleep(0.05)
            disconnect.set()
            await asyncio.wait_for(waiting, 2)
        finally:
            release.set()
        await asyncio.wait_for(first, 2)

    asyncio.run(run())
