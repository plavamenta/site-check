import unittest

from services.discovery.cloud_storage import identify_storage, storage_alias_references


class StorageProviderTests(unittest.TestCase):
    def test_azure_account_is_not_bucket(self):
        result = identify_storage("Demoassets.blob.core.windows.net.")
        self.assertEqual(result["provider"], "Azure Blob Storage")
        self.assertEqual(result["account"], "demoassets")
        self.assertIsNone(result["bucket"])

    def test_spaces_origin_and_cdn(self):
        for endpoint in [
            "assets.nyc3.digitaloceanspaces.com",
            "assets.nyc3.cdn.digitaloceanspaces.com",
        ]:
            result = identify_storage(endpoint)
            self.assertEqual(result["provider"], "DigitalOcean Spaces")
            self.assertEqual(result["bucket"], "assets")
            self.assertEqual(result["region"], "nyc3")
        self.assertIsNone(identify_storage("nyc3.digitaloceanspaces.com")["bucket"])

    def test_r2_account_and_public_host_do_not_invent_bucket(self):
        for endpoint in [
            "a" * 32 + ".r2.cloudflarestorage.com",
            "pub-" + "b" * 32 + ".r2.dev",
        ]:
            result = identify_storage(endpoint)
            self.assertEqual(result["provider"], "Cloudflare R2")
            self.assertIsNone(result["bucket"])

    def test_lookalikes_not_matched(self):
        for endpoint in [
            "foo.blob.core.windows.net.example.com",
            "x.nyc3.digitaloceanspaces.com",
            "foo.r2.dev",
            "evil.r2.cloudflarestorage.com",
            "assets.nyc3.digitaloceanspaces.com.example.org",
            "abc.blob.core.windows.net/",
        ]:
            self.assertIsNone(identify_storage(endpoint), endpoint)

    def test_alias_references_deduplicate_per_hop_without_access_claim(self):
        aliases = [
            {
                "hostname": "assets.example.com",
                "target": "assets.nyc3.digitaloceanspaces.com",
                "record_type": kind,
            }
            for kind in ["A", "AAAA", "A"]
        ]
        result = storage_alias_references(aliases)
        self.assertEqual(len(result), 1)
        self.assertEqual(result[0]["record_types"], ["A", "AAAA"])
        self.assertEqual(result[0]["access_status"], "not_verified")

    def test_new_providers_recognized_in_html_reference_parser(self):
        from services.discovery.content_discovery import storage_reference

        for endpoint in (
            "demoassets.blob.core.windows.net",
            "assets.nyc3.digitaloceanspaces.com",
            "pub-" + "a" * 32 + ".r2.dev",
        ):
            result = storage_reference(
                "https://" + endpoint + "/object.png?signature=secret",
                "https://example.com/",
            )
            self.assertEqual(result["endpoint"], endpoint)
            self.assertEqual(result["access_status"], "not_verified")
            self.assertNotIn("secret", str(result))
            self.assertNotIn("object.png", str(result))

    def test_dns_verification_attaches_storage_to_existing_queries(self):
        from types import SimpleNamespace
        from unittest.mock import patch

        from services.discovery.dns_verify import verify_subdomain

        class Hop(list):
            name = "assets.example.com."

        class Answer(list):
            chaining_result = SimpleNamespace(
                cnames=[
                    Hop([SimpleNamespace(target="demoassets.blob.core.windows.net.")])
                ]
            )

        def answer(hostname, record_type, **kwargs):
            address = "8.8.8.8" if record_type == "A" else "2001:4860::8888"
            return Answer([SimpleNamespace(to_text=lambda: address)])

        with patch("services.discovery.dns_verify.create_resolver") as create:
            create.return_value.resolve.side_effect = answer
            report = verify_subdomain("assets.example.com")
            self.assertEqual(create.return_value.resolve.call_count, 2)
        self.assertEqual(len(report["storage_references"]), 1)
        self.assertEqual(
            report["storage_references"][0]["provider"], "Azure Blob Storage"
        )
        self.assertEqual(report["storage_references"][0]["record_types"], ["A", "AAAA"])
