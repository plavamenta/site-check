import json
import re
import shutil
import subprocess
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from threading import BoundedSemaphore
from uuid import uuid4

from schemas.api import APIStatus as S
from services.common import process_runner
from services.common.domains import DOMAIN_PATTERN
from services.common.investigation_scope import describe_scope, is_in_scope
from services.common.outcomes import ServiceFailure, mark_failure
from services.common.ttl_cache import TTLCache

# Bound retained snapshots, not individual table pages. Large results must
# remain searchable; the cap is explicit and applies only above this limit.
MAX_SUBDOMAINS = 50_000
MAX_PAGE_SIZE = 250
PAGE_SIZE = 15
SOURCE_PATTERN = re.compile(r"[a-z0-9_-]{1,64}")
INTERESTING_LABELS = frozenset(
    {
        "dev",
        "development",
        "stage",
        "staging",
        "admin",
        "vpn",
        "test",
        "testing",
        "qa",
        "uat",
        "internal",
        "mail",
        "smtp",
        "imap",
        "pop",
        "pop3",
        "mx",
        "webmail",
        "autodiscover",
        "api",
    }
)


class SnapshotExpired(Exception):
    """The requested discovery snapshot is no longer retained."""


def is_dynamic_hostname(hostname, scope):
    # A DNS name label is only a heuristic; no address or service inference.
    return "dynamic" in hostname[: -(len(scope) + 1)].split(".")


def is_interesting_hostname(hostname, scope):
    return bool(
        INTERESTING_LABELS.intersection(
            (
                re.sub(r"\d+$", "", token)
                for token in re.split(r"[.-]+", hostname[: -(len(scope) + 1)])
            )
        )
    )


SUBFINDER_PATH = shutil.which("subfinder") or str(Path.home() / ".local/bin/subfinder")

PROVIDER_CONFIG = str(Path.home() / ".config/subfinder/provider-config.yaml")

scan_slots = BoundedSemaphore(2)

CACHE = TTLCache(ttl=3600, max_entries=8, cacheable=lambda result: True)


def get_or_run_subfinder(domain, *, refresh=False, snapshot_id=None):
    # Pages must never silently rescan or combine different snapshots.
    if snapshot_id is not None:
        report = CACHE.get_if_present(domain)
        if report is None or report["snapshot_id"] != snapshot_id:
            raise SnapshotExpired()
        return report
    return CACHE.get_or_fetch(domain, lambda: run_subfinder(domain), refresh=refresh)


def run_subfinder(domain):

    command = [
        SUBFINDER_PATH,
        "-d",
        domain,
        "-silent",
        "-oJ",
        "-cs",
        "-duc",
        "-pc",
        PROVIDER_CONFIG,
        "-timeout",
        "30",
        "-max-time",
        "3",
        "-rls",
        "virustotal=3/m",
    ]

    # For a nested scope, query only providers that support recursive names.
    if domain != describe_scope(domain)["registered_domain"]:
        command.append("-recursive")

    if not scan_slots.acquire(blocking=False):
        raise ServiceFailure(
            "Discovery service is busy. Try again later.", S.UNAVAILABLE, "BUSY"
        )

    try:
        process = process_runner.run_process(
            command,
            timeout=200,
        )

    finally:
        scan_slots.release()

    if process.returncode != 0:
        raise ServiceFailure("Subfinder execution failed", S.ERROR, "WORKER_FAILED")

    return {
        **parse_subfinder_output(process.stdout, domain),
        "snapshot_id": uuid4().hex,
        "checked_at": datetime.now(timezone.utc).isoformat(),
    }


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
        if not isinstance(sources, list):
            sources = []

        if not sources and item.get("source"):
            sources = [item["source"]]

        valid_sources = {
            name.strip().lower()
            for name in sources
            if isinstance(name, str) and SOURCE_PATTERN.fullmatch(name.strip().lower())
        }
        discovered.setdefault(hostname, set()).update(valid_sources)

    # Keep likely dynamic endpoint names accessible, but put other names
    # first. No hostname is removed based on this heuristic.
    names = sorted(
        discovered, key=lambda name: (is_dynamic_hostname(name, domain), name)
    )
    selected = names[:MAX_SUBDOMAINS]
    source_counts = Counter(source for name in selected for source in discovered[name])

    return {
        "total_found": len(names),
        "retained_count": len(selected),
        "subdomains": selected,
        "details": {name: sorted(discovered[name]) for name in selected},
        "source_counts": dict(sorted(source_counts.items())),
        "dynamic_count": sum(is_dynamic_hostname(name, domain) for name in selected),
        "truncated": len(names) > MAX_SUBDOMAINS,
    }


def paginate_snapshot(
    data, domain, *, page, page_size, search, provider, hide_dynamic, interesting
):
    search = search.strip().lower()
    details = data["details"]
    matched = [
        name
        for name in data["subdomains"]
        if (not search or search in name)
        and (not provider or provider in details.get(name, ()))
        and (not hide_dynamic or not is_dynamic_hostname(name, domain))
        and (not interesting or is_interesting_hostname(name, domain))
    ]
    total_pages = max(1, (len(matched) + page_size - 1) // page_size)
    page = min(page, total_pages)
    offset = (page - 1) * page_size
    selected = matched[offset : offset + page_size]
    return {
        **{
            key: value
            for key, value in data.items()
            if key not in {"subdomains", "details"}
        },
        "subdomains": selected,
        "details": {name: details.get(name, []) for name in selected},
        "total_matching": len(matched),
        "page": page,
        "page_size": page_size,
        "total_pages": total_pages,
    }


def get_subdomains(
    hostname,
    *,
    page=1,
    page_size=PAGE_SIZE,
    search="",
    provider="",
    hide_dynamic=False,
    interesting=False,
    refresh=False,
    snapshot_id=None,
):

    domain = hostname.lower().strip().rstrip(".")

    result = {
        "domain": domain,
        "total_found": 0,
        "retained_count": 0,
        "total_matching": 0,
        "page": 1,
        "page_size": page_size,
        "total_pages": 1,
        "snapshot_id": None,
        "source_counts": {},
        "dynamic_count": 0,
        "subdomains": [],
        "details": {},
        "truncated": False,
        "source": "Subfinder",
        "cached": False,
        "error": None,
    }

    try:
        metadata = describe_scope(domain)
        result["registered_domain"] = metadata["registered_domain"]
        result["recursive"] = domain != metadata["registered_domain"]

        data = get_or_run_subfinder(domain, refresh=refresh, snapshot_id=snapshot_id)

        result.update(
            paginate_snapshot(
                data,
                domain,
                page=page,
                page_size=page_size,
                search=search,
                provider=provider,
                hide_dynamic=hide_dynamic,
                interesting=interesting,
            )
        )

    except FileNotFoundError:
        result = mark_failure(
            result, S.UNAVAILABLE, "NOT_INSTALLED", "Subfinder is not installed"
        )

    except subprocess.TimeoutExpired:
        result = mark_failure(
            result, S.UNAVAILABLE, "WORKER_TIMEOUT", "Subfinder discovery timed out"
        )

    except OSError:
        result = mark_failure(
            result, S.UNAVAILABLE, "WORKER_UNAVAILABLE", "Unable to execute Subfinder"
        )

    except ServiceFailure as error:
        result = mark_failure(result, error.status, error.code, str(error))

    except ValueError:
        result = mark_failure(
            result, S.ERROR, "INVALID_TARGET", "Invalid discovery target"
        )

    return result
