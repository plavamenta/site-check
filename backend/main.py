
import re
import ipaddress
from typing import Literal
from urllib.parse import urlsplit
from fastapi import FastAPI, HTTPException
from pydantic import BaseModel, Field
import tldextract
from services.domain.domain_info import get_domain_info
from services.domain.hosting_info import get_hosting_info
from services.domain.infrastructure_info import get_infrastructure_info
from services.domain.ssl_info import get_ssl_info, is_public_ip
from services.domain.ip_privacy import get_ip_privacy
from services.dns.dns_info import (
    get_dns_info,
    get_system_addresses
)
from services.dns.dns_comparison import compare_dns_resolvers
from services.dns.dns_records import get_detailed_dns_records
from services.dns.dns_security import get_dns_security
from services.discovery.subdomains import get_subdomains
from services.discovery.dns_verify import verify_subdomains
from services.discovery.reverse_ip import get_reverse_ip
from services.reputation.virustotal_reputation import get_virustotal_reputation
from services.reputation.abuseipdb import get_abuseipdb_reputation
from services.reputation.urlhaus import get_urlhaus_reputation
from services.reputation.urlscan import get_urlscan_reputation

from services.web_security.security_headers import get_security_headers

app = FastAPI()

class DNSVerificationRequest(BaseModel):
    hostnames: list[str] = Field(
        min_length=1,
        max_length=15
    )


def validate_domain(domain):

    domain = domain.lower().strip().rstrip(".")

    pattern = (
        r"(?=.{1,253}$)"
        r"(?:[a-z0-9](?:[a-z0-9-]{0,61}"
        r"[a-z0-9])?\.)+"
        r"[a-z](?:[a-z0-9-]{0,61}[a-z0-9])?"
    )

    if not re.fullmatch(pattern, domain):
        raise HTTPException(
            status_code=400,
            detail="Invalid domain name"
        )

    return domain


@app.get("/api/status")
def status():
    return {"message": "Backend is working!"}




@app.get("/api/domain/{domain}")
def domain_info(domain: str):

    domain = validate_domain(domain)

    try:

        # Domain registration

        registration_data = get_domain_info(domain)

        # Detailed DNS records
        # Cloudflare is used for this specific panel

        dns_data = get_dns_info(
            domain,
            "cloudflare"
        )

        # Multi-resolver infrastructure analysis

        infrastructure = get_infrastructure_info(
            domain
        )

        return {
            **dns_data,

            **infrastructure,

            "registration": registration_data,

            "resolution_source": "Multi-resolver",

            "dns_records_source": "Cloudflare"
        }

    except ValueError as error:

        raise HTTPException(
            status_code=400,
            detail=str(error)
        )



@app.get("/api/subdomains/{domain}")
def subdomain_info(domain: str):

    domain = validate_domain(domain)

    return get_subdomains(domain)


@app.post("/api/subdomains/{domain}/verify")
def verify_subdomain_dns(
    domain: str,
    request: DNSVerificationRequest
):

    domain = validate_domain(domain)

    extract = tldextract.TLDExtract(
        suffix_list_urls=()
    )

    registered_domain = extract(
        domain
    ).top_domain_under_public_suffix

    if not registered_domain:

        raise HTTPException(
            status_code=400,
            detail="Invalid registered domain"
        )

    validated_hostnames = []

    for hostname in request.hostnames:

        hostname = validate_domain(hostname)

        if not hostname.endswith(
            "." + registered_domain
        ):

            raise HTTPException(
                status_code=400,
                detail=(
                    "Hostname does not belong "
                    "to the target domain"
                )
            )

        validated_hostnames.append(hostname)

    return verify_subdomains(
        validated_hostnames
    )

@app.get("/api/dns-comparison/{domain}")
def dns_comparison(domain: str):

    domain = validate_domain(domain)

    return compare_dns_resolvers(domain)

@app.get("/api/dns-records/{domain}")
def detailed_dns_records(
    domain: str,
    resolver: str = "cloudflare"
):

    domain = validate_domain(domain)

    try:

        return get_detailed_dns_records(
            domain,
            resolver
        )

    except ValueError as error:

        raise HTTPException(
            status_code=400,
            detail=str(error)
        )

@app.get("/api/dns-security/{domain}")
def dns_security(
    domain: str,
    selector: str | None = None
):

    domain = validate_domain(domain)

    try:

        return get_dns_security(
            domain,
            selector
        )

    except ValueError as error:

        raise HTTPException(
            status_code=400,
            detail=str(error)
        )


@app.get("/api/discovery/{domain}")
def discovery_info(domain: str):

    domain = validate_domain(domain)

    comparison = compare_dns_resolvers(domain)

    addresses = []

    for resolver in comparison["resolvers"]:

        resolved = (
            resolver["ipv4"] +
            resolver["ipv6"]
        )

        for address in resolved:

            try:

                address = str(
                    ipaddress.ip_address(address)
                )

            except ValueError:
                continue

            if is_public_ip(address):

                addresses.append(address)

    addresses = list(dict.fromkeys(addresses))

    return {
        "domain": domain,
        "public_addresses": addresses
    }


@app.get("/api/reverse-ip/{ip}")
def reverse_ip_lookup(ip: str):

    try:
        address = ipaddress.ip_address(ip)

    except ValueError:
        raise HTTPException(
            status_code=400,
            detail="Invalid IP address"
        )

    if not is_public_ip(str(address)):
        raise HTTPException(
            status_code=400,
            detail="Only public IP addresses are supported"
        )

    return get_reverse_ip(str(address))

@app.get("/api/ip-privacy/{ip}")
def ip_privacy(ip: str):

    try:

        address = ipaddress.ip_address(ip)

    except ValueError:

        raise HTTPException(
            status_code=400,
            detail="Invalid IP address"
        )

    if not is_public_ip(str(address)):

        raise HTTPException(
            status_code=400,
            detail="Only public IP addresses are supported"
        )

    return get_ip_privacy(str(address))

@app.get("/api/reputation/virustotal/{domain}")
def virustotal_reputation(
    domain: str,
    url: str | None = None,
    refresh: bool = False
):

    domain = validate_domain(domain)

    if url is None:
        return get_virustotal_reputation(
            domain,
            "domain",
            refresh=refresh
        )

    try:
        parsed = urlsplit(url)

        if (
            parsed.scheme not in ("http", "https")
            or parsed.hostname != domain
            or parsed.username
            or parsed.password
            or parsed.query
            or parsed.fragment
        ):
            raise ValueError()

    except ValueError:
        raise HTTPException(
            status_code=400,
            detail=(
                "Enter a public HTTP(S) URL belonging "
                "to the selected hostname, without "
                "credentials, query parameters or fragments."
            )
        )

    return get_virustotal_reputation(
        url,
        "url",
        refresh=refresh
    )


@app.get("/api/reputation/abuseipdb/{ip}")
def abuseipdb_reputation(
    ip: str,
    refresh: bool = False
):

    try:

        return get_abuseipdb_reputation(
            ip,
            refresh=refresh
        )

    except ValueError as error:

        raise HTTPException(
            status_code=400,
            detail=str(error)
        )

@app.get("/api/reputation/urlhaus/{domain}")
def urlhaus_reputation(
    domain: str,
    refresh: bool = False
):

    domain = validate_domain(domain)

    return get_urlhaus_reputation(
        domain,
        refresh
    )

@app.get("/api/reputation/urlscan/{domain}")
def urlscan_reputation(
    domain: str,
    refresh: bool = False
):

    domain = validate_domain(domain)

    return get_urlscan_reputation(
        domain,
        refresh
    )

@app.get("/api/web-security/headers/{domain}")
def security_headers(
    domain: str,
    refresh: bool = False,
    path: str = "/"
):

    domain = validate_domain(domain)

    # ==================== PATH VALIDATION ====================

    if (
        len(path) > 2048
        or not path.startswith("/")
        or path.startswith("//")
        or "\\" in path
        or "?" in path
        or "#" in path
        or not path.isascii()
        or any(
            ord(char) <= 32 or ord(char) == 127
            for char in path
        )
        or re.search(r"%(?![0-9a-fA-F]{2})", path)
    ):

        raise HTTPException(
            status_code=400,
            detail="Invalid or unsupported URL path"
        )

    return get_security_headers(
        domain,
        refresh=refresh,
        path=path
    )