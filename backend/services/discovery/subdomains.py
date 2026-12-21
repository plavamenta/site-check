import subprocess
import shutil
import json
import time
import tldextract

from pathlib import Path
from functools import lru_cache
from threading import BoundedSemaphore, Lock
from concurrent.futures import Future
from copy import deepcopy

from services.common.domains import DOMAIN_PATTERN


MAX_SUBDOMAINS = 1000

SUBFINDER_PATH = (
    shutil.which("subfinder")
    or str(Path.home() / ".local/bin/subfinder")
)

PROVIDER_CONFIG = str(
    Path.home()
    / ".config/subfinder/provider-config.yaml"
)

extract_domain = tldextract.TLDExtract(
    suffix_list_urls=()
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

    return parse_subfinder_output(process.stdout, domain)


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

        if not hostname:
            continue

        hostname = hostname.lower().rstrip(".")

        if not DOMAIN_PATTERN.fullmatch(hostname):
            continue

        if not hostname.endswith("." + domain):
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

    extracted = extract_domain(hostname)

    domain = extracted.top_domain_under_public_suffix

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

        if not domain:
            raise ValueError(
                "Invalid registered domain"
            )

        if not DOMAIN_PATTERN.fullmatch(domain):
            raise ValueError("Invalid domain")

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
