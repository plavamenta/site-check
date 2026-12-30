"""One lifecycle for isolated analysis workers and external discovery tools."""

import json
import os
import signal
import subprocess
from time import monotonic, sleep

from schemas.api import APIStatus
from services.common.cancellation import check_cancelled
from services.common.outcomes import Failure, ServiceReport
from services.common.worker_env import worker_env

POLL_SECONDS = 0.1
TERMINATE_SECONDS = 0.25


def _stop(process):
    # Workers have their own POSIX process group: terminate descendants too,
    # including those still holding the output pipe after their parent exits.
    if os.name == "posix":

        def send(sig):
            try:
                os.killpg(process.pid, sig)
            except ProcessLookupError:
                pass

        send(signal.SIGTERM)
        # Keep the leader unreaped until the process group has been killed.
        sleep(TERMINATE_SECONDS)
        send(signal.SIGKILL)
    else:
        process.kill()
    try:
        process.communicate(timeout=1)
    except subprocess.TimeoutExpired:
        # An unexpected descendant may have inherited the pipes. Do not let
        # that keep the direct child or its worker slot alive indefinitely.
        process.stdout.close()
        process.stderr.close()
        process.wait()


def run_process(command, *, timeout, cwd=None):
    """Return completed output, or terminate and reap on timeout/cancellation.

    No shell, no inherited provider secrets; stdout/stderr stay private.
    """
    check_cancelled()
    end = monotonic() + timeout
    with subprocess.Popen(
        command,
        cwd=cwd,
        env=worker_env(),
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        encoding="utf-8",
        errors="replace",
        start_new_session=os.name == "posix",
    ) as process:
        try:
            while True:
                check_cancelled()
                left = end - monotonic()
                if left <= 0:
                    raise subprocess.TimeoutExpired(command, timeout)
                try:
                    stdout, stderr = process.communicate(
                        timeout=min(POLL_SECONDS, left)
                    )
                except subprocess.TimeoutExpired:
                    continue
                check_cancelled()
                return subprocess.CompletedProcess(
                    command, process.returncode, stdout, stderr
                )
        except BaseException:
            if process.returncode is None:
                _stop(process)
            raise


def encode_worker_result(report):
    failure = getattr(report, "failure", None)
    return json.dumps(
        {
            "data": dict(report),
            "failure": {"status": failure.status.value, "code": failure.code}
            if failure
            else None,
        },
        ensure_ascii=True,
    )


def worker_result(process, prefix):
    """Read only the last framed result from a successful worker."""
    if process.returncode == 0:
        for line in reversed(process.stdout.splitlines()):
            if line.startswith(prefix):
                data = json.loads(line[len(prefix) :])
                if not isinstance(data, dict) or set(data) != {"data", "failure"}:
                    return None
                if not isinstance(data["data"], dict):
                    return None
                failure = data["failure"]
                if failure is None:
                    return data["data"]
                if not isinstance(failure, dict) or set(failure) != {"status", "code"}:
                    return None
                return ServiceReport(
                    data["data"],
                    failure=Failure(APIStatus(failure["status"]), failure["code"]),
                )
    return None
