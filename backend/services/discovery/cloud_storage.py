import re
from time import monotonic

import dns.exception
import dns.resolver

from schemas.api import APIStatus as S
from services.common.outcomes import mark_failure
from services.dns.resolver import create_named_resolver

MAX_HOPS = 5
DNS_BUDGET = 5.0

REGION = r"[a-z]{2}(?:-[a-z0-9]+)+-[0-9]+"
S3_PATH_HOST = re.compile(rf"s3(?:[.-](?P<region>{REGION}))?\.amazonaws\.com")
BUCKET = r"[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?"

S3_ENDPOINT = re.compile(
    rf"(?P<bucket>{BUCKET})\.s3"
    rf"(?:(?:[.-]|\.dualstack\.)(?P<region>{REGION}))?"
    r"\.amazonaws\.com"
)

S3_WEBSITE = re.compile(
    rf"(?P<bucket>{BUCKET})\.s3-website[.-]"
    rf"(?P<region>{REGION})\.amazonaws\.com"
)

GCS_ENDPOINT = re.compile(rf"(?P<bucket>{BUCKET})\.storage\.googleapis\.com")


# Provider service endpoints, not guesses based on brand names.
AZURE_BLOB = re.compile(r"(?P<account>[a-z0-9]{3,24})\.blob\.core\.windows\.net")
SPACES = re.compile(
    rf"(?:(?P<bucket>{BUCKET})\.)?(?P<region>[a-z]{{2,8}}[0-9]+)"
    r"(?P<cdn>\.cdn)?\.digitaloceanspaces\.com"
)
R2_API = re.compile(r"(?P<account>[0-9a-f]{32})\.r2\.cloudflarestorage\.com")
R2_PUBLIC = re.compile(r"pub-[0-9a-f]{32}\.r2\.dev")


def identify_storage(hostname):
    if not isinstance(hostname, str):
        return None
    hostname = hostname.lower().rstrip(".")
    if len(hostname) > 253 or not all(
        re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label)
        for label in hostname.split(".")
    ):
        return None

    match = AZURE_BLOB.fullmatch(hostname)
    if match:
        return {
            "provider": "Azure Blob Storage",
            "account": match["account"],
            "bucket": None,
            "region": None,
            "endpoint_type": "Blob endpoint",
        }

    match = SPACES.fullmatch(hostname)
    if match and (match["bucket"] is None or 3 <= len(match["bucket"]) <= 63):
        # A regional API endpoint has no bucket name in DNS.
        if not match["cdn"] or match["bucket"]:
            return {
                "provider": "DigitalOcean Spaces",
                "bucket": match["bucket"],
                "region": match["region"],
                "endpoint_type": "CDN endpoint" if match["cdn"] else "REST API",
            }

    match = R2_API.fullmatch(hostname)
    if match:
        return {
            "provider": "Cloudflare R2",
            "account": match["account"],
            "bucket": None,
            "region": None,
            "endpoint_type": "S3-compatible API",
        }

    if R2_PUBLIC.fullmatch(hostname):
        return {
            "provider": "Cloudflare R2",
            "bucket": None,
            "region": None,
            "endpoint_type": "Public development URL",
        }

    for pattern, endpoint_type in (
        (S3_WEBSITE, "Website"),
        (S3_ENDPOINT, "REST API"),
    ):
        match = pattern.fullmatch(hostname)

        if match and 3 <= len(match["bucket"]) <= 63:
            return {
                "provider": "Amazon S3",
                "bucket": match["bucket"],
                "region": match["region"],
                "endpoint_type": endpoint_type,
            }

    if hostname in (
        "storage.googleapis.com",
        "c.storage.googleapis.com",
    ):
        return {
            "provider": "Google Cloud Storage",
            "bucket": None,
            "region": None,
            "endpoint_type": "Storage endpoint",
        }

    match = GCS_ENDPOINT.fullmatch(hostname)

    if match and len(match["bucket"]) >= 3:
        return {
            "provider": "Google Cloud Storage",
            "bucket": match["bucket"],
            "region": None,
            "endpoint_type": "Storage endpoint",
        }

    return None


def storage_alias_references(aliases):
    """Classify already-observed DNS hops; never resolve or access storage."""
    references = {}
    for hop in aliases:
        target = hop.get("target")
        storage = identify_storage(target)
        if storage is None:
            continue
        key = (hop["hostname"], target)
        if key not in references:
            references[key] = {
                **storage,
                "hostname": hop["hostname"],
                "endpoint": target,
                "source": "DNS address response",
                "record_types": [],
                "access_status": "not_verified",
            }
        record_type = hop.get("record_type")
        if (
            record_type in {"A", "AAAA"}
            and record_type not in references[key]["record_types"]
        ):
            references[key]["record_types"].append(record_type)
    return list(references.values())


def get_cloud_storage(domain, hostname):
    """Discover storage references in DNS, without accessing buckets."""
    report = {
        "domain": domain,
        "hostname": hostname,
        "source": "DNS CNAME",
        "resolver": "Cloudflare",
        "status": "no_reference",
        "references": [],
        "cname_chain": [],
        "error": None,
        "note": None,
    }

    def incomplete(message):
        report["status"] = "incomplete"
        return mark_failure(report, S.UNAVAILABLE, "DNS_INCOMPLETE", message)

    current = hostname
    visited = set()
    deadline = monotonic() + DNS_BUDGET

    try:
        resolver = create_named_resolver("cloudflare", timeout=2, lifetime=DNS_BUDGET)

        for _ in range(MAX_HOPS):
            if current in visited:
                return incomplete("CNAME loop detected")

            visited.add(current)
            remaining = deadline - monotonic()

            if remaining <= 0:
                return incomplete("DNS lookup timed out")

            answer = resolver.resolve(
                current, "CNAME", search=False, lifetime=remaining
            )

            records = list(answer)

            if len(records) != 1:
                return incomplete("Ambiguous CNAME response")

            target = str(records[0].target).lower().rstrip(".")

            report["cname_chain"].append(
                {
                    "hostname": current,
                    "target": target,
                }
            )

            storage = identify_storage(target)

            if storage:
                report["references"].append(
                    {
                        **storage,
                        "hostname": current,
                        "endpoint": target,
                        "source": "DNS CNAME",
                        "access_status": "not_verified",
                    }
                )
                report["status"] = "found"
                return report

            if target != domain and not target.endswith("." + domain):
                report["status"] = "incomplete"
                report["note"] = "Stopped at an external CNAME target."
                return report

            current = target

        return incomplete("CNAME chain limit reached")

    except dns.resolver.NoAnswer:
        return report

    except dns.resolver.NXDOMAIN:
        report["status"] = "not_found"
        report["note"] = "DNS hostname does not exist."
        return report

    except dns.exception.Timeout:
        return incomplete("DNS lookup timed out")

    except (dns.exception.DNSException, OSError):
        return incomplete("DNS lookup failed")


def is_storage_endpoint(hostname):
    return bool(identify_storage(hostname) or S3_PATH_HOST.fullmatch(hostname))
