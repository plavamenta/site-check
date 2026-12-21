import ssl
import socket

from services.common.network import is_public_ip
from services.domain.certificate_info import extract_certificate_info


def classify_verification_error(error):
    code = error.verify_code
    message = error.verify_message.lower()

    if code in (2, 20, 21):
        return "Issuer chain not verified"

    if code in (18, 19):
        return "Self-signed certificate not trusted"

    if code == 9:
        return "Certificate not yet valid"

    if code == 10:
        return "Certificate expired"

    if code == 23:
        return "Certificate revoked"

    if "hostname mismatch" in message or "ip address mismatch" in message:
        return "Hostname mismatch"

    return "Certificate verification failed"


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

                "certificate_present": True,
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
        "certificate_present": None,
        "metadata_verified": None,
        "verification_reason": None,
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
                "verification_reason": classify_verification_error(error),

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
