from services.server_side.public_documents import parse_security


def test_lowercase_rfc3339_expiry_is_accepted():
    parsed = parse_security(
        b"Contact: mailto:a@example.com\nExpires: 2999-01-29t12:28:03z\n"
    )
    assert parsed["expiry_status"] == "current"
