from services.client_side.html_analysis import MAX_ITEMS, analyze_html


def test_new_static_inventory_is_bounded_and_redacted():
    report = analyze_html(
        b"""
        <script src="https://cdnjs.cloudflare.com/ajax/libs/jquery/3.7.1/jquery.min.js?token=secret"></script>
        <script src="https://cdn.jsdelivr.net/npm/react@18.2.0/umd/react.production.min.js"></script>
        <script src="/lodash.min.js"></script>
        <script src="https://www.googletagmanager.com/gtm.js?id=secret"></script>
        <script src="https://googletagmanager.com.example.net/not-a-tracker.js"></script>
        <link rel="stylesheet" href="https://cdn.example.net/main.css" integrity="sha256-abc">
        <iframe src="https://other.example.net/frame" sandbox="allow-scripts extra" referrerpolicy="no-referrer"></iframe>
        <iframe src="https://other.example.net/ignored" srcdoc="private text"></iframe>
        <form action="https://other.example.net/submit" method="post"></form>
        <script>const socket = "wss://socket.example.net/events?token=secret";</script>
        """,
        "https://example.com/",
    )
    assert {(r["name"], r["version_hint"]) for r in report["libraries"]} == {
        ("jQuery", "3.7.1"),
        ("React", "18.2.0"),
        ("Lodash", None),
    }
    assert report["summary"]["cross_origin_forms"] == 1
    assert report["summary"]["cross_origin_iframes"] == 1
    assert report["iframes"][0]["sandbox_tokens"] == ["allow-scripts"]
    assert report["iframes"][1]["kind"] == "srcdoc"
    assert report["iframes"][1]["url"] is None
    assert [r["service"] for r in report["tracking"]] == ["Google Tag Manager"]
    assert report["websockets"][0]["value"] == "wss[:]//socket[.]example[.]net/events"
    assert report["websockets"][0]["redacted"]
    assert "secret" not in str(report) and "private text" not in str(report)
    assert any(row["integrity"] == "declared" for row in report["dependencies"])


def test_external_reference_limit_and_same_host_different_origin():
    body = '<img src="http://example.com/a">-' + "".join(
        f'<img src="https://cdn.example.net/{i}">' for i in range(MAX_ITEMS + 4)
    )
    report = analyze_html(body.encode(), "https://example.com/")
    assert report["summary"]["cross_origin_resource_references"] == MAX_ITEMS + 5
    assert len(report["dependencies"]) == MAX_ITEMS
    assert report["truncated"]


def test_duplicate_references_and_styled_link():
    report = analyze_html(
        b'<img src="https://cdn.example.net/a?x=1"><img src="https://cdn.example.net/a?x=2">'
        b'<link rel="canonical" href="https://other.example.net/">',
        "https://example.com/",
    )
    assert len(report["dependencies"]) == 1
    assert report["dependencies"][0]["references"] == 2
