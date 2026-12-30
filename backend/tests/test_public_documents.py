import unittest
from unittest.mock import Mock, patch

from services.common import document_connection, http_client
from services.server_side import public_documents as docs


class PublicDocumentTests(unittest.TestCase):
    def test_security_fields_and_redaction(self):
        result = docs.parse_security(
            b"Contact: mailto:security@example.com\n"
            b"Expires: 2099-01-01T00:00:00Z\n"
            b"Policy: https://example.com/policy?token=private\n"
        )
        self.assertEqual(result["expiry_status"], "current")
        self.assertEqual(result["contacts"], ["mailto:security@example.com"])
        self.assertEqual(result["policy"], ["https://example.com/policy?REDACTED"])

    def test_expired_security(self):
        result = docs.parse_security(
            b"Contact: mailto:s@example.com\nExpires: 2000-01-01T00:00:00Z"
        )
        self.assertEqual(result["expiry_status"], "expired")

    def test_robots(self):
        result = docs.parse_robots(
            b"User-agent: *\nDisallow: /private/ # comment\nAllow: /\n"
            b"Sitemap: https://example.com/sitemap.xml\n"
        )
        self.assertEqual(result["counts"]["disallow"], 1)
        self.assertEqual(result["samples"]["disallow"], ["/private/"])
        self.assertIsNone(docs.parse_robots(b"<html>error</html>"))
        self.assertEqual(docs.parse_robots(b"")["counts"]["disallow"], 0)

    def test_sitemap_and_entities(self):
        content = b'<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9"><url><loc>https://example.com/a?key=secret</loc></url></urlset>'
        parsed = docs.parse_sitemap(content)
        self.assertEqual(parsed["kind"], "urlset")
        self.assertEqual(parsed["locations"], ["https://example.com/a?REDACTED"])
        self.assertIsNone(
            docs.parse_sitemap(b'<!DOCTYPE x [<!ENTITY e "x">]><urlset/>')
        )
        self.assertIsNone(docs.parse_sitemap(b"<html/>"))
        self.assertEqual(
            docs.parse_sitemap(
                b"<sitemapindex><sitemap><loc>https://example.com/a.xml</loc></sitemap></sitemapindex>"
            )["entry_count"],
            1,
        )

    def test_legacy_fallback_only_for_missing(self):
        with patch.object(
            docs,
            "fetch_document",
            side_effect=[
                {"status": "missing", "chain": []},
                {
                    "status": "received",
                    "body": b"Contact: mailto:s@example.com",
                    "content_type": "text/plain",
                    "chain": [],
                },
            ],
        ) as fetch:
            result = docs.inspect_document("example.com", "security.txt")
            self.assertEqual(result["path"], "/security.txt")
            self.assertEqual(result["status"], "present")
            self.assertEqual(fetch.call_count, 2)
        with patch.object(
            docs, "fetch_document", return_value={"status": "unavailable", "chain": []}
        ) as fetch:
            docs.inspect_document("example.com", "security.txt")
            self.assertEqual(fetch.call_count, 1)

    def test_html_not_document(self):
        with patch.object(
            docs,
            "fetch_document",
            return_value={
                "status": "received",
                "chain": [],
                "content_type": "text/html",
                "body": b"Contact: mailto:s@example.com",
            },
        ):
            result = docs.inspect_document("example.com", "security.txt")
            self.assertEqual(result["status"], "unrecognized")
            self.assertNotIn("body", result)

    @staticmethod
    def connection(status=200, location=None, body=b""):
        connection = Mock()
        response = connection.getresponse.return_value
        response.status = status
        response.getheaders.return_value = [("Location", location)] if location else []
        response.getheader.side_effect = lambda name, default=None: (
            "text/plain" if name == "Content-Type" else default
        )
        response.read.return_value = body
        return connection

    def test_same_host_redirect_and_release(self):
        first = self.connection(303, "/new-robots.txt")
        second = self.connection(body=b"User-agent: *")
        with (
            patch.object(
                http_client, "resolve_public_addresses", return_value=["8.8.8.8"]
            ),
            patch.object(
                document_connection, "connect_document", side_effect=[first, second]
            ) as connect,
        ):
            result = docs.fetch_document("example.com", "/robots.txt")
        self.assertEqual(result["status"], "received")
        self.assertEqual(connect.call_count, 2)
        first.close.assert_called_once()
        second.close.assert_called_once()

    def test_external_http_and_query_redirects_not_connected(self):
        for target in [
            "https://other.example/robots.txt",
            "http://example.com/robots.txt",
            "https://example.com/robots.txt?lang=en",
            "https://127.0.0.1/",
        ]:
            with (
                self.subTest(target=target),
                patch.object(
                    http_client, "resolve_public_addresses", return_value=["8.8.8.8"]
                ),
                patch.object(
                    document_connection,
                    "connect_document",
                    return_value=self.connection(302, target),
                ) as connect,
            ):
                self.assertEqual(
                    docs.fetch_document("example.com", "/robots.txt")["status"],
                    "unavailable",
                )
                self.assertEqual(connect.call_count, 1)

    def test_document_size_limit_and_private_dns(self):
        with (
            patch.object(
                http_client, "resolve_public_addresses", return_value=["8.8.8.8"]
            ),
            patch.object(
                document_connection,
                "connect_document",
                return_value=self.connection(body=b"x" * (docs.MAX_BYTES + 1)),
            ),
        ):
            self.assertEqual(
                docs.fetch_document("example.com", "/robots.txt")["status"],
                "unavailable",
            )
        with (
            patch.object(
                http_client,
                "resolve_public_addresses",
                side_effect=ValueError("blocked"),
            ),
            patch.object(document_connection, "connect_document") as connect,
        ):
            self.assertEqual(
                docs.fetch_document("example.com", "/robots.txt")["status"],
                "unavailable",
            )
            connect.assert_not_called()
