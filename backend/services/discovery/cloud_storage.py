import re
from time import monotonic

import dns.exception
import dns.resolver

from services.dns.resolver import create_named_resolver


MAX_HOPS = 5
DNS_BUDGET = 5.0

REGION = r"[a-z]{2}(?:-[a-z0-9]+)+-[0-9]+"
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

GCS_ENDPOINT = re.compile(
    rf"(?P<bucket>{BUCKET})\.storage\.googleapis\.com"
)


def identify_storage(hostname):
    hostname = hostname.lower().rstrip(".")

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
        report["error"] = message
        return report

    current = hostname
    visited = set()
    deadline = monotonic() + DNS_BUDGET

    try:
        resolver = create_named_resolver(
            "cloudflare", timeout=2, lifetime=DNS_BUDGET
        )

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

            report["cname_chain"].append({
                "hostname": current,
                "target": target,
            })

            storage = identify_storage(target)

            if storage:
                report["references"].append({
                    **storage,
                    "hostname": current,
                    "endpoint": target,
                    "source": "DNS CNAME",
                    "access_status": "not_verified",
                })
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
