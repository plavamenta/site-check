import math
from datetime import datetime, timezone

from cryptography import x509
from cryptography.x509.oid import NameOID
from cryptography.hazmat.primitives import hashes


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
