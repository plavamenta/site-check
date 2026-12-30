"""Version-constrained handshakes on one DNS-validated public endpoint."""

import ssl
import warnings
from datetime import datetime, timezone

from services.common.cancellation import AnalysisExecutor
from services.common.http_client import resolve_public_addresses
from services.common.network import connect_public
from services.server_side.cache import CACHE

VERSIONS = (
    ("TLS 1.0", ssl.TLSVersion.TLSv1),
    ("TLS 1.1", ssl.TLSVersion.TLSv1_1),
    ("TLS 1.2", ssl.TLSVersion.TLSv1_2),
    ("TLS 1.3", ssl.TLSVersion.TLSv1_3),
)


# A bounded sample of modern TLS 1.2 suites. Python's SSLContext.set_ciphers
# does not constrain TLS 1.3 suites, so TLS 1.3 is reported as negotiated only.
TLS12_SAMPLE = (
    "ECDHE-RSA-AES128-GCM-SHA256",
    "ECDHE-ECDSA-AES128-GCM-SHA256",
    "ECDHE-RSA-AES256-GCM-SHA384",
    "ECDHE-ECDSA-AES256-GCM-SHA384",
)


def probe_version(domain, address, label, version, offered_cipher=None):
    row = {"version": label, "status": "inconclusive", "cipher": None, "bits": None}
    if offered_cipher:
        row["offered_cipher"] = offered_cipher
    try:
        context = ssl.create_default_context()
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", DeprecationWarning)
            context.minimum_version = version
            context.maximum_version = version
        if version in (ssl.TLSVersion.TLSv1, ssl.TLSVersion.TLSv1_1):
            # Only this diagnostic handshake uses a lower local cipher security
            # level. Keep hostname and certificate verification enabled.
            context.set_ciphers("DEFAULT:@SECLEVEL=0")
        if offered_cipher:
            context.set_ciphers(offered_cipher)
        with connect_public(address, 443, 4) as raw:
            with context.wrap_socket(raw, server_hostname=domain) as tls:
                cipher = tls.cipher()
                row.update(
                    status="supported",
                    cipher=cipher[0],
                    bits=cipher[2],
                    negotiated_version=tls.version(),
                )
    except ssl.SSLCertVerificationError:
        row["reason"] = (
            "Certificate verification failed; protocol support not established"
        )
    except ssl.SSLError as error:
        if error.reason in {
            "TLSV1_ALERT_PROTOCOL_VERSION",
            "SSLV3_ALERT_PROTOCOL_VERSION",
        }:
            row.update(
                status="rejected", reason="Peer rejected the offered protocol version"
            )
        else:
            row["reason"] = (
                "Handshake failed; server or local TLS policy may be responsible"
            )
    except (OSError, ValueError):
        row["reason"] = "Connection unavailable or local TLS version unsupported"
    return row


def get_tls_capabilities(domain, refresh=False):
    domain = domain.lower().rstrip(".")
    key = ("tls-capabilities-v2", domain)
    return CACHE.get_or_fetch(
        key, lambda: _fetch_tls_capabilities(domain), refresh=refresh
    )


def _fetch_tls_capabilities(domain):
    result = {
        "domain": domain,
        "connected_ip": None,
        "port": 443,
        "checked_at": datetime.now(timezone.utc).isoformat(),
        "cached": False,
        "versions": [],
        "cipher_samples": [],
        "status": "unavailable",
    }
    try:
        addresses = resolve_public_addresses(domain, 443)
        if not addresses:
            raise ValueError("No public IP")
        address = next((ip for ip in addresses if ":" not in ip), addresses[0])
    except (OSError, ValueError):
        result["error"] = "Public DNS resolution failed or destination was blocked"
        return result
    result["connected_ip"] = address
    # A maximum of four handshakes, for the same IP and SNI.
    with AnalysisExecutor(max_workers=4) as executor:
        result["versions"] = list(
            executor.map(lambda pair: probe_version(domain, address, *pair), VERSIONS)
        )
    if any(
        row["version"] == "TLS 1.2" and row["status"] == "supported"
        for row in result["versions"]
    ):
        with AnalysisExecutor(max_workers=4) as executor:
            result["cipher_samples"] = list(
                executor.map(
                    lambda cipher: probe_version(
                        domain, address, "TLS 1.2", ssl.TLSVersion.TLSv1_2, cipher
                    ),
                    TLS12_SAMPLE,
                )
            )
    complete = all(row["status"] != "inconclusive" for row in result["versions"])
    result["status"] = "ok" if complete else "partial"
    return result
