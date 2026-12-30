import base64
import hashlib
import json
from unittest.mock import patch
from urllib.parse import urlsplit

from services.client_side import advisory_lookup, resource_analysis
from services.client_side.resource_integrity import (
    byte_digests,
    service_worker_references,
    verify_integrity,
)

PAGE = "https://example.com/"
BODY = b'navigator.serviceWorker.register("/sw.js?x=secret");'
DIGESTS = byte_digests(BODY)


def test_sri_uses_strongest_algorithm_and_complete_bytes():
    good = DIGESTS["sha512"]
    wrong = base64.b64encode(b"x" * 64).decode()
    attribute = f"sha256-{DIGESTS['sha256']} sha512-{wrong}"
    assert verify_integrity(attribute, DIGESTS)["status"] == "mismatch"
    assert verify_integrity(attribute + f" sha512-{good}", DIGESTS)["status"] == "match"
    assert verify_integrity(f"sha512-{good}")["status"] == "not_checked"
    assert verify_integrity(f"sha512-{good.rstrip('=')}", DIGESTS)["status"] == "match"
    assert (
        verify_integrity("sha999-abc sha256-invalid", DIGESTS)["status"]
        == "invalid_or_unsupported"
    )
    assert verify_integrity(None, DIGESTS)["status"] == "not_declared"
    assert verify_integrity("sha256-" + "a" * 9000, DIGESTS)["status"] == "unavailable"


def test_static_service_worker_reference_parser_ignores_comments_and_strings():
    source = (
        BODY
        + b'\n// navigator.serviceWorker.register("/not.js")\n'
        + b'const x="navigator.serviceWorker.register(abc)"; window.navigator.serviceWorker.register(workerURL);'
    )
    result = service_worker_references(source, PAGE)
    assert result["status"] == "ok"
    assert [row["url"] for row in result["references"]] == [
        "https://example.com/sw.js",
        None,
    ]
    assert "secret" not in json.dumps(result)


def test_resource_collection_uses_existing_scope_and_never_returns_bytes():
    html = f"""<script src="/a.js" integrity="sha384-{DIGESTS["sha384"]}"></script>
      <script src="https://cdn.example.net/jquery-3.6.0.min.js" integrity="sha256-{DIGESTS["sha256"]}"></script>
      <script src="https://cdn.example.net/missing.js"></script>
      <script src="/a.js" integrity="sha256-{DIGESTS["sha256"]}"></script>
      <link rel="stylesheet" href="https://cdn.example.net/deleted.css">
      <img src="https://cdn.example.net/logo.png">""".encode()
    calls = []
    collector = resource_analysis.ResourceCollector(True)

    def fetch(host, url, limit, media, **kw):
        calls.append((url, limit))
        if "deleted.css" in url or "missing.js" in url:
            return url, 410, None, False
        return url, 200, BODY[:limit], False

    with patch.object(collector, "fetch", side_effect=fetch):
        result = collector.inspect(
            html, PAGE, resource_analysis.new_report("example.com", PAGE, True)
        )
    assert [r["integrity"]["status"] for r in result["scripts"]] == [
        "match",
        "match",
        "not_declared",
        "match",
    ]
    assert sum(url.endswith("/a.js") for url, _ in calls) == 1
    assert result["scripts"][0]["sha256"] == hashlib.sha256(BODY).hexdigest()
    assert result["summary"]["missing_external"] == 2
    assert result["inventory_complete"]
    assert result["dependencies"][0]["package"] == "jquery"
    assert result["external_resources"][0]["status"] == "missing"
    assert result["external_resources"][1]["status"] == "observed"
    assert {r["url"] for r in result["service_workers"]} == {
        "https://example.com/sw.js"
    }
    assert "secret" not in json.dumps(result)
    assert "digests" not in json.dumps(result)
    assert "navigator.serviceWorker.register" not in json.dumps(result)
    assert (PAGE + "sw.js", 1) not in calls


def test_cross_origin_not_collected_without_opt_in_and_partial_bytes_not_verified():
    html = f"""<script src="/big.js" integrity="sha256-{DIGESTS["sha256"]}"></script>
    <script src="https://cdn.example.net/a.js" integrity="sha256-{DIGESTS["sha256"]}"></script>
    <img src="https://cdn.example.net/image.png">""".encode()
    collector = resource_analysis.ResourceCollector(False)
    with patch.object(
        collector, "fetch", return_value=(PAGE + "big.js", 200, BODY, True)
    ) as fetch:
        report = collector.inspect(
            html, PAGE, resource_analysis.new_report("example.com", PAGE, False)
        )
    assert fetch.call_count == 1
    assert [row["status"] for row in report["scripts"]] == ["truncated", "skipped"]
    assert all(
        row["integrity"]["status"] == "not_checked" and row["sha256"] is None
        for row in report["scripts"]
    )
    assert report["external_resources"][0]["status"] == "skipped"
    assert report["status"] == "partial"
    assert report["service_worker_status"] == "partial"


def test_reference_ids_distinguish_approved_query_variants_and_reject_sensitive_params():
    a = resource_analysis.reference_id(urlsplit(PAGE + "app.js?lang=en"))
    b = resource_analysis.reference_id(urlsplit(PAGE + "app.js?lang=fr"))
    assert a and b and a != b
    assert (
        resource_analysis.reference_id(urlsplit(PAGE + "app.js?token=secret")) is None
    )
    assert (
        resource_analysis.reference_id(urlsplit("https://example.com:8080/app.js"))
        is None
    )


class FakeOSV:
    status_code = 200

    def __enter__(self):
        return self

    def __exit__(self, *_):
        pass

    def iter_content(self, **_):
        yield json.dumps(
            {
                "results": [
                    {
                        "vulns": [{"id": "GHSA-example-123"}],
                        "next_page_token": "private-token",
                    }
                ]
            }
        ).encode()


def test_osv_sends_only_recognized_package_version_and_distinguishes_partial():
    hints = [
        {"package": "jquery", "version": "3.6.0"},
        {"package": "jquery", "version": "3.6.0"},
        {"package": "arbitrary-package", "version": "1.2.3"},
        {"package": "lodash", "version": "4.17"},
    ]
    with patch.object(
        advisory_lookup.provider_http, "post", return_value=FakeOSV()
    ) as post:
        result = advisory_lookup.lookup(hints, refresh=True)
    assert result["status"] == "partial"
    assert result["results"][0]["advisory_ids"] == ["GHSA-example-123"]
    assert post.call_args.kwargs["json"] == {
        "queries": [
            {"package": {"ecosystem": "npm", "name": "jquery"}, "version": "3.6.0"}
        ]
    }
    assert "private-token" not in json.dumps(result)


def test_advisory_lookup_opt_in_and_failed_provider_returns_partial():
    report = resource_analysis.new_report("example.com", PAGE, False)
    report.update(status="ok", dependencies=[{"package": "jquery", "version": "3.6.0"}])
    with (
        patch.object(resource_analysis, "run_worker", return_value=report),
        patch.object(
            advisory_lookup,
            "lookup",
            return_value={"status": "unavailable", "results": []},
        ) as lookup,
    ):
        assert (
            resource_analysis.get_resource_analysis("example.com", refresh=True)[
                "advisories"
            ]["status"]
            == "not_checked"
        )
        lookup.assert_not_called()
        assert (
            resource_analysis.get_resource_analysis(
                "example.com", lookup_advisories=True, refresh=True
            )["status"]
            == "partial"
        )
        lookup.assert_called_once()
