
import ssl
import socket
import ipaddress
import math

from datetime import datetime, timezone

from cryptography import x509
from cryptography.x509.oid import NameOID
from cryptography.hazmat.primitives import hashes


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


def get_name_attribute(name, attribute):

    values = name.get_attributes_for_oid(attribute)

    return values[0].value if values else None


def get_alternative_names(cert):

    try:

        extension = cert.extensions.get_extension_for_class(
            x509.SubjectAlternativeName
        )

        return extension.value.get_values_for_type(
            x509.DNSName
        )

    except x509.ExtensionNotFound:

        return []


def extract_certificate_info(raw_certificate):

    cert = x509.load_der_x509_certificate(
        raw_certificate
    )

    now = datetime.now(timezone.utc)

    valid_from = cert.not_valid_before_utc
    expiration = cert.not_valid_after_utc

    remaining = (
        expiration - now
    ).total_seconds() / 86400

    return {
        "subject": get_name_attribute(
            cert.subject,
            NameOID.COMMON_NAME
        ),

        "issuer": (
            get_name_attribute(
                cert.issuer,
                NameOID.ORGANIZATION_NAME
            )
            or get_name_attribute(
                cert.issuer,
                NameOID.COMMON_NAME
            )
        ),

        "valid_from": valid_from.isoformat(),

        "expiration_date": expiration.isoformat(),

        "days_remaining": math.floor(remaining),

        "expired": now > expiration,

        "not_yet_valid": now < valid_from,

        "alternative_names": get_alternative_names(
            cert
        ),

        "serial_number": format(
            cert.serial_number, "X"
        ),

        "fingerprint_sha256": cert.fingerprint(
            hashes.SHA256()
        ).hex(":"),

        "signature_algorithm": (
            cert.signature_algorithm_oid.dotted_string
        ),

        "subject_dn": cert.subject.rfc4514_string(),

        "issuer_dn": cert.issuer.rfc4514_string(),

        "self_issued": cert.subject == cert.issuer
    }


def retrieve_certificate(domain, address, verify=True):

    context = ssl.create_default_context()

    if not verify:

        # Diagnostic retrieval only.
        # Never send HTTP requests or sensitive data
        # through this unverified TLS connection.

        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE

    with socket.create_connection(
        (address, 443),
        timeout=5
    ) as sock:

        with context.wrap_socket(
            sock,
            server_hostname=domain
        ) as tls:

            certificate = tls.getpeercert(
                binary_form=True
            )

            if not certificate:
                raise ValueError(
                    "No certificate presented"
                )

            result = extract_certificate_info(
                certificate
            )

            cipher = tls.cipher()

            result.update({
                "tls_version": tls.version(),

                "cipher": (
                    cipher[0] if cipher else None
                ),

                "connected_ip": address,

                "metadata_verified": verify
            })

            return result


def get_ssl_info(domain, addresses):

    result = {
        "status": "Unavailable",
        "valid": None,
        "issuer": None,
        "subject": None,
        "valid_from": None,
        "expiration_date": None,
        "days_remaining": None,
        "expired": None,
        "not_yet_valid": None,
        "self_issued": None,
        "alternative_names": [],
        "serial_number": None,
        "fingerprint_sha256": None,
        "signature_algorithm": None,
        "subject_dn": None,
        "issuer_dn": None,
        "tls_version": None,
        "cipher": None,
        "connected_ip": None,
        "metadata_verified": None,
        "verification_code": None,
        "verification_error": None,
        "metadata_error": None,
        "error": None
    }

    addresses = list(dict.fromkeys(addresses))

    if not addresses:

        result["error"] = "No IP addresses found"

        return result

    if not all(
        is_public_ip(ip) for ip in addresses
    ):

        result["status"] = "Blocked"

        result["error"] = (
            "Non-public IP address detected"
        )

        return result

    for address in addresses[:3]:

        try:

            # First attempt: normal TLS verification

            certificate = retrieve_certificate(
                domain,
                address,
                verify=True
            )

            result.update(certificate)

            result.update({
                "status": "Valid",
                "valid": True,
                "error": None
            })

            return result

        except ssl.SSLCertVerificationError as error:

            result.update({
                "status": "Invalid",
                "valid": False,
                "connected_ip": address,

                "verification_code": (
                    error.verify_code
                ),

                "verification_error": (
                    error.verify_message
                ),

                "error": error.verify_message
            })

            try:

                # Second attempt: retrieve metadata
                # without trusting the certificate

                certificate = retrieve_certificate(
                    domain,
                    address,
                    verify=False
                )

                result.update(certificate)

            except (ssl.SSLError, OSError, ValueError):

                result["metadata_error"] = (
                    "Unable to retrieve certificate "
                    "metadata after verification failure"
                )

            return result

        except socket.timeout:

            result["error"] = (
                "TLS connection timed out"
            )

        except ConnectionRefusedError:

            result["error"] = (
                "Connection to port 443 refused"
            )

        except ssl.SSLError:

            result["error"] = (
                "TLS handshake failed"
            )

        except OSError as error:

            result["error"] = (
                f"Connection to {address}:443 failed: {error}"
            )

            result["connected_ip"] = address
            
        except ValueError:

            result["error"] = (
                "Unable to parse certificate"
            )

    return result
