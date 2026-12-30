import json
import unittest
from unittest.mock import patch

from services.server_side import hsts_preload as preload


class PreloadTests(unittest.TestCase):
    def lookup(self, body, status=200):
        with (
            patch.object(preload, "resolve_public_addresses", return_value=["8.8.8.8"]),
            patch.object(preload, "PublicHTTPSConnection") as factory,
        ):
            connection = factory.return_value
            response = connection.getresponse.return_value
            response.status = status
            response.read.return_value = json.dumps(body).encode()
            result = preload._lookup("assets.example.com")
            factory.assert_called_once_with("hstspreload.org", "8.8.8.8", 443)
            args, _ = connection.request.call_args
            self.assertEqual(args, ("GET", "/api/v2/status?domain=assets.example.com"))
            connection.close.assert_called_once()
            return result

    def test_parent_entry(self):
        result = self.lookup(
            {
                "name": "assets.example.com",
                "status": "preloaded",
                "preloadedDomain": "example.com",
            }
        )
        self.assertEqual(result["status"], "preloaded")
        self.assertEqual(result["preloaded_domain"], "example.com")

    def test_unknown_distinct_from_unavailable(self):
        body = {
            "name": "assets.example.com",
            "status": "unknown",
            "preloadedDomain": "",
        }
        self.assertEqual(self.lookup(body)["status"], "unknown")
        self.assertEqual(self.lookup(body, 503)["status"], "unavailable")

    def test_invalid_response_and_redirect(self):
        self.assertEqual(
            self.lookup({"name": "other.example.com", "status": "preloaded"})["status"],
            "unavailable",
        )
        self.assertEqual(
            self.lookup(
                {
                    "name": "assets.example.com",
                    "status": "preloaded",
                    "preloadedDomain": "badexample.com",
                }
            )["status"],
            "unavailable",
        )
        self.assertEqual(self.lookup({}, 302)["status"], "unavailable")

    def test_invalid_domain_rejected_without_lookup(self):
        with patch.object(preload, "_lookup") as lookup:
            with self.assertRaises(ValueError):
                preload.get_hsts_preload("https://example.com/")
            lookup.assert_not_called()
