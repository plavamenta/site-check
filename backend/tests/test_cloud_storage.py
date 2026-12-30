"""Offline tests for cloud storage references observed in DNS.

All CNAME answers and failures are synthetic. No bucket is accessed.
"""

import unittest
from types import SimpleNamespace
from unittest.mock import Mock, patch

import dns.exception
import dns.resolver

from services.discovery import cloud_storage


class IdentifyStorageTests(unittest.TestCase):
    def test_s3_global_endpoint(self):
        self.assertEqual(
            cloud_storage.identify_storage("demo-assets.s3.amazonaws.com"),
            {
                "provider": "Amazon S3",
                "bucket": "demo-assets",
                "region": None,
                "endpoint_type": "REST API",
            },
        )

    def test_s3_regional_and_dualstack_endpoints(self):
        for host in (
            "demo-assets.s3.eu-west-1.amazonaws.com",
            "demo-assets.s3-eu-west-1.amazonaws.com",
            "demo-assets.s3.dualstack.eu-west-1.amazonaws.com",
        ):
            with self.subTest(host=host):
                result = cloud_storage.identify_storage(host)
                self.assertEqual(result["provider"], "Amazon S3")
                self.assertEqual(result["bucket"], "demo-assets")
                self.assertEqual(result["region"], "eu-west-1")
                self.assertEqual(result["endpoint_type"], "REST API")

    def test_s3_website_endpoints(self):
        for host in (
            "demo-assets.s3-website.eu-west-1.amazonaws.com",
            "demo-assets.s3-website-eu-west-1.amazonaws.com",
        ):
            with self.subTest(host=host):
                result = cloud_storage.identify_storage(host)
                self.assertEqual(result["provider"], "Amazon S3")
                self.assertEqual(result["bucket"], "demo-assets")
                self.assertEqual(result["region"], "eu-west-1")
                self.assertEqual(result["endpoint_type"], "Website")

    def test_s3_endpoint_normalizes_case_and_trailing_dot(self):
        result = cloud_storage.identify_storage("DEMO-ASSETS.S3.AMAZONAWS.COM.")
        self.assertEqual(result["bucket"], "demo-assets")

    def test_gcs_generic_endpoint_does_not_invent_bucket(self):
        for host in ("storage.googleapis.com", "c.storage.googleapis.com"):
            with self.subTest(host=host):
                result = cloud_storage.identify_storage(host)
                self.assertEqual(result["provider"], "Google Cloud Storage")
                self.assertIsNone(result["bucket"])
                self.assertEqual(result["endpoint_type"], "Storage endpoint")

    def test_gcs_virtual_hosted_endpoint(self):
        self.assertEqual(
            cloud_storage.identify_storage("demo-assets.storage.googleapis.com"),
            {
                "provider": "Google Cloud Storage",
                "bucket": "demo-assets",
                "region": None,
                "endpoint_type": "Storage endpoint",
            },
        )

    def test_non_storage_and_lookalike_domains(self):
        for host in (
            "example.com",
            "cdn.example.com",
            "demo-assets.s3.amazonaws.com.example.com",
            "demo-assets.storage.googleapis.com.example.com",
            "example.cloudfront.net",
            "s3.amazonaws.com",
            "example.amazonaws.com",
            "demo-assets.storage-googleapis.com",
        ):
            with self.subTest(host=host):
                self.assertIsNone(cloud_storage.identify_storage(host))

    def test_s3_bucket_length_limits(self):
        for bucket in ("ab", "a" * 64):
            with self.subTest(bucket=bucket):
                self.assertIsNone(
                    cloud_storage.identify_storage(f"{bucket}.s3.amazonaws.com")
                )
        for bucket in ("abc", "a" * 63):
            with self.subTest(bucket=bucket):
                self.assertEqual(
                    cloud_storage.identify_storage(f"{bucket}.s3.amazonaws.com")[
                        "bucket"
                    ],
                    bucket,
                )


def cname_answer(*targets):
    return [SimpleNamespace(target=target) for target in targets]


class CloudStorageDNSTests(unittest.TestCase):
    def setUp(self):
        self.resolver = Mock()
        self.resolver.resolve.side_effect = AssertionError("Unexpected DNS lookup")
        self.resolver_factory = self.enterContext(
            patch.object(
                cloud_storage, "create_named_resolver", return_value=self.resolver
            )
        )
        self.clock = self.enterContext(
            patch.object(cloud_storage, "monotonic", return_value=100.0)
        )

    def lookup(self, *answers):
        self.resolver.resolve.side_effect = list(answers)
        return cloud_storage.get_cloud_storage("example.com", "assets.example.com")

    def assert_no_access_claim(self, report):
        for reference in report["references"]:
            self.assertEqual(reference["access_status"], "not_verified")

    def test_direct_s3_reference(self):
        report = self.lookup(cname_answer("demo-assets.s3.amazonaws.com."))
        self.assertEqual(report["status"], "found")
        self.assertIsNone(report["error"])
        self.assertEqual(report["references"][0]["bucket"], "demo-assets")
        self.assert_no_access_claim(report)
        self.assertEqual(
            report["cname_chain"],
            [
                {
                    "hostname": "assets.example.com",
                    "target": "demo-assets.s3.amazonaws.com",
                }
            ],
        )
        self.resolver_factory.assert_called_once_with(
            "cloudflare", timeout=2, lifetime=cloud_storage.DNS_BUDGET
        )
        self.resolver.resolve.assert_called_once_with(
            "assets.example.com",
            "CNAME",
            search=False,
            lifetime=cloud_storage.DNS_BUDGET,
        )

    def test_same_domain_chain_to_gcs(self):
        report = self.lookup(
            cname_answer("storage.example.com."),
            cname_answer("c.storage.googleapis.com."),
        )
        self.assertEqual(report["status"], "found")
        self.assertEqual(len(report["cname_chain"]), 2)
        self.assertEqual(report["references"][0]["hostname"], "storage.example.com")
        self.assertEqual(report["references"][0]["provider"], "Google Cloud Storage")
        self.assertIsNone(report["references"][0]["bucket"])
        self.assert_no_access_claim(report)

    def test_unrecognized_external_cname_is_not_followed(self):
        for target in ("cdn.example.net.", "notexample.com."):
            with self.subTest(target=target):
                self.resolver.resolve.reset_mock()
                report = self.lookup(cname_answer(target))
                self.assertEqual(report["status"], "incomplete")
                self.assertEqual(report["references"], [])
                self.assertEqual(report["note"], "Stopped at an external CNAME target.")
                self.assertEqual(self.resolver.resolve.call_count, 1)

    def test_no_cname_record(self):
        report = self.lookup(dns.resolver.NoAnswer())
        self.assertEqual(report["status"], "no_reference")
        self.assertEqual(report["references"], [])
        self.assertIsNone(report["error"])

    def test_dns_name_not_found(self):
        report = self.lookup(dns.resolver.NXDOMAIN())
        self.assertEqual(report["status"], "not_found")
        self.assertTrue(report["note"])
        self.assertEqual(report["references"], [])

    def test_dns_timeout_is_incomplete(self):
        report = self.lookup(dns.exception.Timeout())
        self.assertEqual(report["status"], "incomplete")
        self.assertEqual(report["error"], "DNS lookup timed out")

    def test_dns_exception_is_incomplete(self):
        for error in (dns.exception.DNSException(), OSError("synthetic failure")):
            with self.subTest(error=type(error).__name__):
                report = self.lookup(error)
                self.assertEqual(report["status"], "incomplete")
                self.assertEqual(report["error"], "DNS lookup failed")

    def test_missing_or_multiple_cname_targets_are_ambiguous(self):
        for answer in (
            cname_answer(),
            cname_answer("one.example.com.", "two.example.com."),
        ):
            with self.subTest(answer=answer):
                report = self.lookup(answer)
                self.assertEqual(report["status"], "incomplete")
                self.assertEqual(report["error"], "Ambiguous CNAME response")
                self.assertEqual(report["references"], [])

    def test_cname_loop_is_not_followed_indefinitely(self):
        report = self.lookup(
            cname_answer("storage.example.com."),
            cname_answer("assets.example.com."),
        )
        self.assertEqual(report["status"], "incomplete")
        self.assertEqual(report["error"], "CNAME loop detected")
        self.assertEqual(self.resolver.resolve.call_count, 2)

    def test_cname_hop_limit(self):
        answers = [
            cname_answer(f"hop-{i}.example.com.") for i in range(cloud_storage.MAX_HOPS)
        ]
        report = self.lookup(*answers)
        self.assertEqual(report["status"], "incomplete")
        self.assertEqual(report["error"], "CNAME chain limit reached")
        self.assertEqual(self.resolver.resolve.call_count, cloud_storage.MAX_HOPS)

    def test_dns_budget_prevents_additional_lookup(self):
        self.clock.side_effect = [100.0, 100.0 + cloud_storage.DNS_BUDGET]
        report = cloud_storage.get_cloud_storage("example.com", "assets.example.com")
        self.assertEqual(report["status"], "incomplete")
        self.assertEqual(report["error"], "DNS lookup timed out")
        self.resolver.resolve.assert_not_called()


if __name__ == "__main__":
    unittest.main()
