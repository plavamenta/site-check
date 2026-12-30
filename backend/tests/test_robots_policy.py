from unittest.mock import patch

import pytest

from services.client_side import document_client as document
from services.common.document_fetch import UnexpectedContentType


def load(answer):
    with patch.object(document, "fetch_document", side_effect=[answer]):
        return document.load_robots_policy("example.com", "http")


@pytest.mark.parametrize("status", [400, 401, 403, 404, 410, 451])
def test_client_error_means_no_robots_policy(status):
    assert load((status, None, False, None)) is None


@pytest.mark.parametrize("status", [429, 500, 503])
def test_rate_limit_and_server_error_still_block(status):
    with pytest.raises(document.ContentUnavailable, match=f"HTTP {status}"):
        load((status, None, False, None))


def test_html_catch_all_page_is_not_a_robots_policy():
    assert load(UnexpectedContentType("text/html")) is None
    with pytest.raises(document.ContentUnavailable):
        load(UnexpectedContentType("application/json"))


def test_real_rules_are_still_enforced():
    policy = load((200, b"User-agent: *\nDisallow: /private", False, None))
    assert not policy.can_fetch("http://example.com/private", "SiteCheck")
    assert policy.can_fetch("http://example.com/", "SiteCheck")
