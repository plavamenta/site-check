"""Verify address retry policy without real connections."""

import ssl
import unittest
from unittest.mock import Mock, call, patch

from services.client_side import document_client
from services.common import http_client
from services.common.document_connection import connect_document
from services.common.network import DestinationBlocked
from services.discovery import content_discovery

HOST = "example.com"
FIRST = "8.8.8.8"
SECOND = "1.1.1.1"
IPV6 = "2606:4700:4700::1111"


class DocumentConnectionTests(unittest.TestCase):
    def setUp(self):
        self.enterContext(
            patch(
                "socket.create_connection",
                side_effect=AssertionError("Unexpected connection"),
            )
        )

    def test_first_failure_second_success(self):
        first, second = Mock(), Mock()
        first.connect.side_effect = ConnectionRefusedError()
        factory = Mock(side_effect=[first, second])
        result = connect_document(factory, HOST, [FIRST, SECOND], 443)
        self.assertIs(result, second)
        self.assertEqual(
            factory.call_args_list, [call(HOST, FIRST, 443), call(HOST, SECOND, 443)]
        )
        first.close.assert_called_once()
        second.close.assert_not_called()

    def test_ipv6_gets_attempt_and_attempts_are_bounded(self):
        failed = [Mock() for _ in range(3)]
        for conn in failed:
            conn.connect.side_effect = TimeoutError()
        factory = Mock(side_effect=failed)
        with self.assertRaises(TimeoutError):
            connect_document(
                factory, HOST, [IPV6, FIRST, FIRST, SECOND, "9.9.9.9"], 443
            )
        self.assertEqual(
            factory.call_args_list,
            [call(HOST, FIRST, 443), call(HOST, SECOND, 443), call(HOST, IPV6, 443)],
        )
        for conn in failed:
            conn.close.assert_called_once()

    def test_invalid_address_blocks_entire_answer_set(self):
        for addresses in ([], [FIRST, "127.0.0.1"], [FIRST, "::1"]):
            with self.subTest(addresses=addresses):
                factory = Mock()
                with self.assertRaises(DestinationBlocked):
                    connect_document(factory, HOST, addresses, 443)
                factory.assert_not_called()

    def test_certificate_error_does_not_retry(self):
        conn = Mock()
        conn.connect.side_effect = ssl.SSLCertVerificationError("Invalid certificate")
        factory = Mock(return_value=conn)
        with self.assertRaises(ssl.SSLCertVerificationError):
            connect_document(factory, HOST, [FIRST, SECOND], 443)
        factory.assert_called_once_with(HOST, FIRST, 443)
        conn.close.assert_called_once()

    def test_documents_use_retry_helper(self):
        for module in (document_client, content_discovery):
            with self.subTest(module=module.__name__):
                first, second = Mock(), Mock()
                first.connect.side_effect = ConnectionRefusedError()
                response = second.getresponse.return_value
                response.status = 200
                response.getheader.side_effect = lambda name, default="": {
                    "Content-Type": "text/html",
                    "Content-Encoding": "identity",
                }.get(name, default)
                response.read.return_value = b"<html>"
                with (
                    patch.object(
                        http_client,
                        "resolve_public_addresses",
                        return_value=[FIRST, SECOND],
                    ),
                    patch.object(
                        http_client,
                        "PublicHTTPSConnection",
                        side_effect=[first, second],
                    ) as factory,
                ):
                    result = module.fetch_document(
                        HOST, "https://" + HOST + "/", 512, ("text/html",)
                    )
                self.assertEqual(result, (200, b"<html>", False, None))
                self.assertEqual(
                    factory.call_args_list,
                    [call(HOST, FIRST, 443), call(HOST, SECOND, 443)],
                )
                first.request.assert_not_called()
                first.close.assert_called_once()
                second.request.assert_called_once()
                second.close.assert_called_once()

    def test_http_response_does_not_trigger_retry(self):
        for module in (document_client, content_discovery):
            with self.subTest(module=module.__name__):
                conn = Mock()
                conn.getresponse.return_value.status = 403
                conn.getresponse.return_value.getheader.return_value = ""
                with (
                    patch.object(
                        http_client,
                        "resolve_public_addresses",
                        return_value=[FIRST, SECOND],
                    ),
                    patch.object(
                        http_client, "PublicHTTPSConnection", return_value=conn
                    ) as factory,
                ):
                    result = module.fetch_document(
                        HOST, "https://" + HOST + "/", 512, ("text/html",)
                    )
                self.assertEqual(result, (403, None, False, None))
                factory.assert_called_once_with(HOST, FIRST, 443)
                conn.close.assert_called_once()


if __name__ == "__main__":
    unittest.main()
