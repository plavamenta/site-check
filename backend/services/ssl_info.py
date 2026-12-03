
import ssl
import socket
import ipaddress

from datetime import datetime, timezone


def is_public_ip(address):

    try:
        ip = ipaddress.ip_address(address)

        if not ip.is_global or ip.is_multicast:
            return False

        if ip.is_reserved or ip.is_loopback:
            return False

        if ip.version == 6:
            if ip.ipv4_mapped or ip.sixtofour or ip.teredo:
                return False

            if ip not in ipaddress.ip_network("2000::/3"):
                return False

        return True

    except ValueError:
        return False


def parse_certificate_name(name):

    attributes = {}

    for group in name:
        for key, value in group:
            attributes[key] = value

    return attributes


def parse_certificate_date(value):

    if not value:
        return None

    timestamp = ssl.cert_time_to_seconds(value)

    return datetime.fromtimestamp(
        timestamp,
        tz=timezone.utc
    )


def get_ssl_info(domain, addresses):

    result = {
        "status": "Unavailable",
        "valid": None,
        "issuer": None,
        "subject": None,
        "valid_from": None,
        "expiration_date": None,
        "days_remaining": None,
        "alternative_names": [],
        "tls_version": None,
        "cipher": None,
        "connected_ip": None,
        "error": None
    }

    if not addresses:
        result["error"] = "No IP addresses found"
        return result

    if not all(is_public_ip(ip) for ip in addresses):

        result["status"] = "Blocked"
        result["error"] = "Non-public IP address detected"

        return result

    context = ssl.create_default_context()

    # Limit the number of connection attempts
    for address in addresses[:3]:

        try:

            with socket.create_connection(
                (address, 443),
                timeout=5
            ) as sock:

                with context.wrap_socket(
                    sock,
                    server_hostname=domain
                ) as tls:

                    cert = tls.getpeercert()

                    issuer = parse_certificate_name(
                        cert.get("issuer", [])
                    )

                    subject = parse_certificate_name(
                        cert.get("subject", [])
                    )

                    valid_from = parse_certificate_date(
                        cert.get("notBefore")
                    )

                    expiration = parse_certificate_date(
                        cert.get("notAfter")
                    )

                    now = datetime.now(timezone.utc)

                    result.update({
                        "status": "Valid",
                        "valid": True,

                        "issuer": (
                            issuer.get("organizationName")
                            or issuer.get("commonName")
                        ),

                        "subject": subject.get("commonName"),

                        "valid_from": (
                            valid_from.isoformat()
                            if valid_from else None
                        ),

                        "expiration_date": (
                            expiration.isoformat()
                            if expiration else None
                        ),

                        "days_remaining": (
                            (expiration - now).days
                            if expiration else None
                        ),

                        "alternative_names": [
                            value
                            for kind, value in
                            cert.get("subjectAltName", [])
                            if kind == "DNS"
                        ],

                        "tls_version": tls.version(),
                        "cipher": tls.cipher()[0],
                        "connected_ip": address,
                        "error": None
                    })

                    return result

        except ssl.SSLCertVerificationError as error:

            result["status"] = "Invalid"
            result["valid"] = False
            result["connected_ip"] = address
            result["error"] = error.verify_message

            return result

        except (ssl.SSLError, OSError):

            result["error"] = "TLS connection failed"

    return result
