import ssl
import unittest
from unittest.mock import MagicMock, patch

from services.server_side import tls_capabilities as tls


class TLSCapabilityTests(unittest.TestCase):
    def test_successful_verified_handshake(self):
        context = MagicMock()
        context.wrap_socket.return_value.__enter__.return_value.cipher.return_value = (
            "TEST-CIPHER",
            "TLSv1.2",
            128,
        )
        context.wrap_socket.return_value.__enter__.return_value.version.return_value = (
            "TLSv1.2"
        )
        with (
            patch.object(tls.ssl, "create_default_context", return_value=context),
            patch("socket.create_connection"),
        ):
            row = tls.probe_version(
                "example.com", "8.8.8.8", "TLS 1.2", ssl.TLSVersion.TLSv1_2
            )
        self.assertEqual(row["status"], "supported")
        self.assertEqual(row["cipher"], "TEST-CIPHER")
        self.assertEqual(context.minimum_version, ssl.TLSVersion.TLSv1_2)
        self.assertEqual(context.maximum_version, ssl.TLSVersion.TLSv1_2)
        self.assertEqual(
            context.wrap_socket.call_args.kwargs["server_hostname"], "example.com"
        )

    def test_cipher_sample_constrains_offered_cipher(self):
        context = MagicMock()
        context.wrap_socket.return_value.__enter__.return_value.cipher.return_value = (
            "ECDHE-RSA-AES128-GCM-SHA256",
            "TLSv1.2",
            128,
        )
        with (
            patch.object(tls.ssl, "create_default_context", return_value=context),
            patch("socket.create_connection"),
        ):
            row = tls.probe_version(
                "example.com",
                "8.8.8.8",
                "TLS 1.2",
                ssl.TLSVersion.TLSv1_2,
                tls.TLS12_SAMPLE[0],
            )
        context.set_ciphers.assert_called_once_with(tls.TLS12_SAMPLE[0])
        self.assertEqual(row["status"], "supported")
        self.assertEqual(row["offered_cipher"], tls.TLS12_SAMPLE[0])

    def test_timeout_not_rejected(self):
        with patch("socket.create_connection", side_effect=TimeoutError):
            result = tls.probe_version(
                "example.com", "8.8.8.8", "TLS 1.2", ssl.TLSVersion.TLSv1_2
            )
        self.assertEqual(result["status"], "inconclusive")

    def test_cert_failure_inconclusive(self):
        context = MagicMock()
        context.wrap_socket.side_effect = ssl.SSLCertVerificationError(
            "invalid certificate"
        )
        with (
            patch.object(tls.ssl, "create_default_context", return_value=context),
            patch("socket.create_connection"),
        ):
            result = tls.probe_version(
                "example.com", "8.8.8.8", "TLS 1.2", ssl.TLSVersion.TLSv1_2
            )
        self.assertEqual(result["status"], "inconclusive")

    def test_rejected_version_distinct_from_handshake_failure(self):
        for reason, expected in [
            ("TLSV1_ALERT_PROTOCOL_VERSION", "rejected"),
            ("SSLV3_ALERT_HANDSHAKE_FAILURE", "inconclusive"),
        ]:
            error = ssl.SSLError("handshake failed")
            error.reason = reason
            with patch("socket.create_connection", side_effect=error):
                row = tls.probe_version(
                    "example.com", "8.8.8.8", "TLS 1.2", ssl.TLSVersion.TLSv1_2
                )
            self.assertEqual(row["status"], expected)

    def test_all_four_use_one_address(self):
        with (
            patch.object(
                tls,
                "resolve_public_addresses",
                return_value=["2001:4860:4860::8888", "8.8.8.8"],
            ),
            patch.object(
                tls,
                "probe_version",
                side_effect=lambda d, ip, label, ver, offered=None: {
                    "version": label,
                    "status": "supported",
                },
            ) as probe,
        ):
            result = tls.get_tls_capabilities("example.com", refresh=True)
        self.assertEqual(result["connected_ip"], "8.8.8.8")
        self.assertEqual(result["status"], "ok")
        self.assertEqual(probe.call_count, 8)
        self.assertEqual(len(result["cipher_samples"]), 4)
        self.assertTrue(all(call.args[1] == "8.8.8.8" for call in probe.call_args_list))

    def test_blocked_resolution_no_connections(self):
        with (
            patch.object(
                tls, "resolve_public_addresses", side_effect=ValueError("blocked")
            ),
            patch.object(tls, "probe_version") as probe,
        ):
            result = tls.get_tls_capabilities("example.com", refresh=True)
        self.assertEqual(result["status"], "unavailable")
        probe.assert_not_called()
