"""Offline static HTML analysis tests; no HTTP client or browser is used."""

import unittest

from services.client_side.html_analysis import (
    MAX_ITEMS,
    analyze_elements,
    analyze_html,
    display_reference,
    origin_key,
    parse_http_url,
    srcset_candidates,
)

HOME = "https://example.com/index.html"


class Tag:
    """Minimal tag interface used to test analysis independently of parsing."""

    def __init__(self, name, **attributes):
        self.name = name
        self.attributes = attributes
        self.attrs = attributes

    def get(self, name):
        return self.attributes.get(name)

    def has_attr(self, name):
        return name in self.attributes


class URLTests(unittest.TestCase):
    def test_relative_and_protocol_relative_url(self):
        for value, expected in (
            ("app.js", "https://example.com/app.js"),
            ("//cdn.example.net/app.js", "https://cdn.example.net/app.js"),
        ):
            with self.subTest(value=value):
                self.assertEqual(parse_http_url(value, HOME).geturl(), expected)

    def test_unsupported_urls_are_ignored(self):
        for value in (
            "",
            "javascript:alert(1)",
            "data:text/plain,abc",
            "mailto:test@example.com",
            "https://user:password@example.com/a",
            "https://example.com:bad/",
            "https://bad host.example.com/",
            "https://example.com\\bad",
        ):
            with self.subTest(value=value):
                self.assertIsNone(parse_http_url(value, HOME))

    def test_default_port_origin_equivalence(self):
        self.assertEqual(
            origin_key(parse_http_url("https://example.com:443/a", HOME)),
            origin_key(parse_http_url("https://example.com/b", HOME)),
        )
        self.assertNotEqual(
            origin_key(parse_http_url("https://example.com:8443/a", HOME)),
            origin_key(parse_http_url("https://example.com/b", HOME)),
        )

    def test_display_omits_query_and_fragment(self):
        parsed = parse_http_url(
            "https://example.com/app.js?token=example-value#fragment", HOME
        )
        self.assertEqual(display_reference(parsed), "https://example.com/app.js")

    def test_ordinary_srcset_candidates(self):
        self.assertEqual(
            srcset_candidates("a.png 1x, b.png 2x"),
            ["a.png", "b.png"],
        )
        self.assertEqual(srcset_candidates("data:image/png;base64,xyz"), [])


class ElementAnalysisTests(unittest.TestCase):
    def test_scripts_inventory_and_sri_presence(self):
        report = analyze_elements(
            [
                Tag("script"),
                Tag("script", src="/main.js"),
                Tag(
                    "script",
                    src="https://cdn.example.net/lib.js",
                    integrity="sha384-demo",
                ),
                Tag("script", src="https://cdn.example.net/extra.js", integrity="  "),
                Tag("script", type="application/ld+json"),
            ],
            HOME,
        )
        self.assertEqual(report["summary"]["script_tags"], 5)
        self.assertEqual(report["summary"]["inline_scripts"], 2)
        self.assertEqual(report["summary"]["external_script_references"], 3)
        self.assertEqual(report["summary"]["cross_origin_scripts"], 2)
        self.assertEqual(report["summary"]["scripts_without_sri"], 2)
        self.assertEqual(report["scripts"][1]["scope"], "same_origin")
        self.assertEqual(report["scripts"][2]["integrity"], "declared")
        self.assertEqual(report["scripts"][3]["integrity"], "not_declared")
        self.assertEqual(report["scripts"][4]["script_type"], "other")

    def test_mixed_content_ignores_ordinary_navigation_links(self):
        report = analyze_elements(
            [
                Tag("script", src="http://cdn.example.net/app.js"),
                Tag("img", src="http://example.com/image.png"),
                Tag("a", href="http://example.net/"),
                Tag("link", rel=["canonical"], href="http://example.com/"),
                Tag("link", rel=["stylesheet"], href="http://example.net/style.css"),
                Tag("video", poster="http://example.net/poster.png"),
                Tag("img", src="//cdn.example.net/secure.png"),
            ],
            HOME,
        )
        self.assertEqual(report["summary"]["mixed_content_references"], 4)
        self.assertEqual(
            [item["tag"] for item in report["mixed_content"]],
            ["script", "img", "link", "video"],
        )

    def test_forms_resolve_action_and_distinguish_http(self):
        report = analyze_elements(
            [
                Tag("form", action="http://example.com/login", method="POST"),
                Tag("form", action="/search"),
                Tag("form"),
                Tag("form", action="https://other.example.net/submit", method="post"),
                Tag("form", action="javascript:void(0)"),
                Tag("form", method="dialog"),
            ],
            HOME,
        )
        self.assertEqual(report["summary"]["forms"], 6)
        self.assertEqual(report["summary"]["http_forms"], 1)
        self.assertEqual(report["forms"][0]["status"], "http")
        self.assertEqual(report["forms"][0]["method"], "POST")
        self.assertEqual(report["forms"][1]["action"], "https://example.com/search")
        self.assertEqual(report["forms"][2]["action"], HOME)
        self.assertTrue(report["forms"][3]["cross_origin"])
        self.assertEqual(report["forms"][4]["status"], "unsupported_reference")
        self.assertEqual(report["forms"][5]["status"], "dialog")

    def test_base_element_applies_to_relative_resources_not_empty_form_action(self):
        report = analyze_elements(
            [
                Tag("base", href="https://cdn.example.net/assets/"),
                Tag("base", href="https://ignored.example.net/"),
                Tag("script", src="app.js"),
                Tag("form"),
                Tag("form", action="submit"),
            ],
            HOME,
        )
        self.assertEqual(
            report["scripts"][0]["url"], "https://cdn.example.net/assets/app.js"
        )
        self.assertEqual(report["forms"][0]["action"], HOME)
        self.assertEqual(
            report["forms"][1]["action"], "https://cdn.example.net/assets/submit"
        )

    def test_external_hosts_are_grouped_by_hostname(self):
        report = analyze_elements(
            [
                Tag("script", src="https://cdn.example.net/one.js"),
                Tag("img", src="https://cdn.example.net/logo.png"),
                Tag("form", action="https://other.example.net/"),
                Tag("img", src="/same.png"),
            ],
            HOME,
        )
        self.assertEqual(report["summary"]["external_hosts"], 2)
        self.assertEqual(
            report["external_hosts"][0],
            {
                "hostname": "cdn.example.net",
                "references": 2,
                "types": ["img", "script"],
            },
        )

    def test_unsupported_script_reference_is_not_reported_as_inline(self):
        report = analyze_elements(
            [
                Tag("script", src="data:text/javascript,example"),
                Tag("script", src=""),
            ],
            HOME,
        )
        self.assertEqual(report["summary"]["inline_scripts"], 0)
        self.assertTrue(
            all(item["kind"] == "unsupported_reference" for item in report["scripts"])
        )

    def test_lists_are_bounded(self):
        report = analyze_elements(
            [
                Tag("script", src=f"https://cdn.example.net/{i}.js")
                for i in range(MAX_ITEMS + 1)
            ],
            HOME,
        )
        self.assertEqual(len(report["scripts"]), MAX_ITEMS)
        self.assertTrue(report["truncated"])
        self.assertEqual(report["summary"]["script_tags"], MAX_ITEMS + 1)

    def test_http_start_page_has_no_mixed_content_classification(self):
        report = analyze_elements(
            [
                Tag("img", src="http://example.net/image.png"),
                Tag("form", action="/login"),
            ],
            "http://example.com/",
        )
        self.assertEqual(report["summary"]["mixed_content_references"], 0)
        self.assertEqual(report["summary"]["http_forms"], 1)


class ClientBehaviorTests(unittest.TestCase):
    def test_inline_event_attributes_report_names_not_code(self):
        report = analyze_elements(
            [
                Tag(
                    "button",
                    onclick="synthetic private code",
                    onboarding="not an event",
                ),
                Tag("img", onload="another synthetic secret", onerror=""),
                Tag("form", onsubmit="return false"),
            ],
            HOME,
        )
        self.assertEqual(report["summary"]["event_handlers"], 4)
        self.assertEqual(
            report["event_handlers"],
            [
                {"tag": "button", "attribute": "onclick"},
                {"tag": "img", "attribute": "onerror"},
                {"tag": "img", "attribute": "onload"},
                {"tag": "form", "attribute": "onsubmit"},
            ],
        )
        self.assertNotIn("synthetic private code", str(report))
        self.assertNotIn("another synthetic secret", str(report))

    def test_inline_javascript_declarations_distinguished_from_data_tags(self):
        report = analyze_elements(
            [
                Tag("script"),
                Tag("script", type="module"),
                Tag("script", type="application/ld+json"),
                Tag("script", src="/app.js"),
            ],
            HOME,
        )
        self.assertEqual(report["summary"]["inline_scripts"], 3)
        self.assertEqual(report["summary"]["inline_js_tags"], 2)

    def test_relative_and_cross_origin_meta_refresh(self):
        report = analyze_elements(
            [
                Tag("meta", **{"http-equiv": "Refresh", "content": "0; URL=/home"}),
                Tag(
                    "meta",
                    **{
                        "http-equiv": "refresh",
                        "content": "5;url='https://example.net/next?token=synthetic#top'",
                    },
                ),
                Tag("meta", **{"http-equiv": "refresh", "content": "10"}),
            ],
            HOME,
        )
        self.assertEqual(report["summary"]["meta_refresh"], 3)
        self.assertEqual(report["summary"]["cross_origin_meta_refresh"], 1)
        first, second, third = report["meta_refresh"]
        self.assertEqual(first["url"], "https://example.com/home")
        self.assertEqual(first["scope"], "same_origin")
        self.assertEqual(second["delay_seconds"], 5)
        self.assertEqual(second["url"], "https://example.net/next")
        self.assertEqual(second["scope"], "cross_origin")
        self.assertEqual(third["status"], "reload")
        self.assertNotIn("synthetic", str(report))

    def test_refresh_unsupported_and_malformed_content_is_not_followed(self):
        report = analyze_elements(
            [
                Tag(
                    "meta",
                    **{"http-equiv": "refresh", "content": "0;url=javascript:void(0)"},
                ),
                Tag("meta", **{"http-equiv": "refresh", "content": "unknown"}),
                Tag("meta", **{"http-equiv": "refresh", "content": "9" * 5000}),
                Tag(
                    "meta",
                    **{"http-equiv": "x-ua-compatible", "content": "0;url=/else"},
                ),
            ],
            HOME,
        )
        self.assertEqual(report["summary"]["meta_refresh"], 3)
        self.assertEqual(
            [item["status"] for item in report["meta_refresh"]],
            ["unsupported_reference", "unrecognized", "unrecognized"],
        )
        self.assertTrue(all(item["url"] is None for item in report["meta_refresh"]))

    def test_event_and_refresh_result_lists_are_bounded(self):
        report = analyze_elements(
            [Tag("button", onclick="code") for _ in range(MAX_ITEMS + 1)]
            + [
                Tag("meta", **{"http-equiv": "refresh", "content": "2"})
                for _ in range(MAX_ITEMS + 1)
            ],
            HOME,
        )
        self.assertTrue(report["truncated"])
        self.assertEqual(report["summary"]["event_handlers"], MAX_ITEMS + 1)
        self.assertEqual(report["summary"]["meta_refresh"], MAX_ITEMS + 1)
        self.assertEqual(len(report["event_handlers"]), MAX_ITEMS)
        self.assertEqual(len(report["meta_refresh"]), MAX_ITEMS)


class HTMLIntegrationTests(unittest.TestCase):
    def test_actual_html_parsing(self):
        result = analyze_html(
            b"""
            <html><head>
              <script src="/app.js"></script>
              <script src="https://cdn.example.net/lib.js" integrity="sha384-demo"></script>
              <link rel="stylesheet" href="http://cdn.example.net/style.css">
            </head><body>
              <img srcset="https://img.example.net/a.png 1x, http://img.example.net/b.png 2x">
              <form action="http://example.com/login" method="post"></form>
            </body></html>
        """,
            HOME,
        )
        self.assertEqual(result["summary"]["script_tags"], 2)
        self.assertEqual(result["summary"]["cross_origin_scripts"], 1)
        self.assertEqual(result["summary"]["mixed_content_references"], 2)
        self.assertEqual(result["summary"]["http_forms"], 1)
        self.assertEqual(result["summary"]["external_hosts"], 2)

    def test_actual_html_event_and_refresh_parsing(self):
        result = analyze_html(
            b"""
            <META HTTP-EQUIV="Refresh" CONTENT="0; URL=/next">
            <button ONCLICK="doSomething()">Open</button>
            <script type="module">/* code not executed */</script>
        """,
            HOME,
        )
        self.assertEqual(result["summary"]["inline_js_tags"], 1)
        self.assertEqual(
            result["event_handlers"], [{"tag": "button", "attribute": "onclick"}]
        )
        self.assertEqual(result["meta_refresh"][0]["url"], "https://example.com/next")

    def test_html_does_not_treat_script_text_as_resource(self):
        result = analyze_html(
            b"""
            <script>const url = 'http://example.net/script.js';</script>
            <p>http://example.net/image.png</p>
        """,
            HOME,
        )
        self.assertEqual(result["summary"]["inline_scripts"], 1)
        self.assertEqual(result["summary"]["external_hosts"], 0)
        self.assertEqual(result["summary"]["mixed_content_references"], 0)


if __name__ == "__main__":
    unittest.main()
