from fastapi import FastAPI, HTTPException
from services.dns_info import (
    get_dns_info,
    get_system_addresses
)
from services.domain_info import get_domain_info
from services.hosting_info import get_hosting_info
from services.subdomains import get_subdomains
from services.ssl_info import get_ssl_info
from services.reverse_ip import get_reverse_ip
import re
from services.dns_verify import verify_subdomains
from pydantic import BaseModel, Field
import tldextract

app = FastAPI()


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

        dns_data = get_dns_info(domain)

        registration_data = get_domain_info(domain)

        addresses = (
            dns_data["ipv4"] + dns_data["ipv6"]
        )

        # SSL/TLS analysis using public DNS

        ssl_data = get_ssl_info(domain, addresses)

        ssl_data["resolution_source"] = "Public DNS"

        # Fall back to system DNS if unavailable

        if ssl_data["status"] == "Unavailable":

            system_addresses = get_system_addresses(domain)

            if system_addresses:

                fallback_ssl = get_ssl_info(
                    domain,
                    system_addresses
                )

                if fallback_ssl["status"] in [
                    "Valid",
                    "Invalid"
                ]:

                    ssl_data = fallback_ssl

                    ssl_data["resolution_source"] = (
                        "System DNS"
                    )

        # Hosting and IP intelligence

        hosting_data = get_hosting_info(addresses)

        return {
            **dns_data,
            "registration": registration_data,
            "ssl": ssl_data,
            "hosting": hosting_data
        }

    except ValueError as error:

        raise HTTPException(
            status_code=404,
            detail=str(error)
        )


@app.get("/api/subdomains/{domain}")
def subdomain_info(domain: str):

    domain = validate_domain(domain)

    return get_subdomains(domain)

@app.get("/api/reverse-ip/{address}")
def reverse_ip(address: str):
    return get_reverse_ip(address)


class DNSVerificationRequest(BaseModel):

    hostnames: list[str] = Field(
        min_length=1,
        max_length=15
    )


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
