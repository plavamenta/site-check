
import subprocess
import shutil
import json
import re
import time
import tldextract

from pathlib import Path
from functools import lru_cache
from threading import BoundedSemaphore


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

DOMAIN_PATTERN = re.compile(
    r"(?=.{1,253}$)"
    r"(?:[a-z0-9](?:[a-z0-9-]{0,61}"
    r"[a-z0-9])?\.)+"
    r"[a-z](?:[a-z0-9-]{0,61}[a-z0-9])?"
)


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

    discovered = {}

    for line in process.stdout.splitlines():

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

        data = run_subfinder(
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
