import subprocess
import shutil
import json
import time

from pathlib import Path
from functools import lru_cache
from threading import BoundedSemaphore, Lock
from concurrent.futures import Future
from copy import deepcopy
from datetime import datetime, timezone

from services.common.domains import DOMAIN_PATTERN
from services.common.investigation_scope import describe_scope, is_in_scope


MAX_SUBDOMAINS = 1000

SUBFINDER_PATH = (
    shutil.which("subfinder")
    or str(Path.home() / ".local/bin/subfinder")
)

PROVIDER_CONFIG = str(
    Path.home()
    / ".config/subfinder/provider-config.yaml"
)

scan_slots = BoundedSemaphore(2)

_scan_lock = Lock()
_pending_scans = {}


def get_or_run_subfinder(domain, cache_period):
    key = (domain, cache_period)

    with _scan_lock:
        future = _pending_scans.get(key)
        owner = future is None

        if owner:
            future = Future()
            _pending_scans[key] = future

    if not owner:
        return deepcopy(future.result())

    try:
        result = run_subfinder(domain, cache_period)
        future.set_result(result)
        return deepcopy(result)

    except BaseException as error:
        if not future.done():
            future.set_exception(error)
        raise

    finally:
        with _scan_lock:
            _pending_scans.pop(key, None)

@lru_cache(maxsize=128)
def run_subfinder(domain, cache_period):

    command = [
        SUBFINDER_PATH,
        "-d", domain,
        "-silent",
        "-oJ",
        "-cs",
        "-duc",
        "-pc", PROVIDER_CONFIG,
        "-timeout", "30",
        "-max-time", "3",
        "-rls", "virustotal=3/m"
    ]

    # For a nested scope, query only providers that support recursive names.
    if domain != describe_scope(domain)["registered_domain"]:
        command.append("-recursive")

    if not scan_slots.acquire(blocking=False):
        raise ValueError(
            "Discovery service is busy. Try again later."
        )

    try:

        process = subprocess.run(
            command,
            capture_output=True,
            text=True,
            timeout=200,
            shell=False
        )

    finally:

        scan_slots.release()

    if process.returncode != 0:
        raise ValueError(
            "Subfinder execution failed"
        )

    return {**parse_subfinder_output(process.stdout, domain),
            "checked_at": datetime.now(timezone.utc).isoformat()}


def parse_subfinder_output(output, domain):
    discovered = {}

    for line in output.splitlines():

        try:
            item = json.loads(line)

        except json.JSONDecodeError:
            continue

        if not isinstance(item, dict):
            continue

        hostname = item.get("host")

        if not isinstance(hostname, str) or not hostname:
            continue

        hostname = hostname.lower().rstrip(".")

        if not DOMAIN_PATTERN.fullmatch(hostname):
            continue

        if not is_in_scope(hostname, domain, include_apex=False):
            continue

        sources = item.get("sources") or []

        if isinstance(sources, str):
            sources = [sources]

        if not sources and item.get("source"):
            sources = [item["source"]]

        if hostname not in discovered:
            discovered[hostname] = set()

        discovered[hostname].update(sources)

    names = sorted(discovered)

    selected = names[:MAX_SUBDOMAINS]

    return {
        "total_found": len(names),
        "subdomains": selected,
        "details": {
            name: sorted(discovered[name])
            for name in selected
        },
        "truncated": len(names) > MAX_SUBDOMAINS
    }


def get_subdomains(hostname):

    domain = hostname.lower().strip().rstrip(".")

    result = {
        "domain": domain,
        "total_found": 0,
        "subdomains": [],
        "details": {},
        "truncated": False,
        "source": "Subfinder",
        "error": None
    }

    try:

        metadata = describe_scope(domain)
        result["registered_domain"] = metadata["registered_domain"]
        result["recursive"] = domain != metadata["registered_domain"]

        cache_period = int(time.time() // 3600)

        data = get_or_run_subfinder(
            domain,
            cache_period
        )

        result.update(data)

    except FileNotFoundError:

        result["error"] = (
            "Subfinder is not installed"
        )

    except subprocess.TimeoutExpired:

        result["error"] = (
            "Subfinder discovery timed out"
        )

    except OSError:

        result["error"] = (
            "Unable to execute Subfinder"
        )

    except ValueError as error:

        result["error"] = str(error)

    return result
