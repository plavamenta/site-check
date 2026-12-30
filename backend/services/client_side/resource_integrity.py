"""SRI evidence on complete retrieved bytes, plus static service-worker references."""

import base64
import hashlib
import hmac
import re
from time import monotonic

from services.client_side.html_analysis import display_reference, parse_http_url
from services.threat_hunting.ast_analysis import (
    javascript_language,
    normalized_path,
    source_utf8,
)

SRI_ALGORITHMS = {"sha256": 32, "sha384": 48, "sha512": 64}
MAX_INTEGRITY_TOKENS = 32
MAX_SW_REFERENCES = 30
MAX_SW_NODES = 60_000


def byte_digests(body):
    return {
        name: base64.b64encode(hashlib.new(name, body).digest()).decode("ascii")
        for name in SRI_ALGORITHMS
    }


def verify_integrity(attribute, digests=None):
    """Select the strongest supported declared algorithm. Never infer a match on partial bytes."""
    if attribute is None:
        return {
            "status": "not_declared",
            "algorithm": None,
            "expected": [],
            "actual": None,
        }
    raw = str(attribute)
    tokens = raw.split()
    if len(raw) > 8192 or len(tokens) > MAX_INTEGRITY_TOKENS:
        return {
            "status": "unavailable",
            "algorithm": None,
            "expected": [],
            "actual": None,
            "reason": "Integrity metadata limit reached",
        }
    supported = {}
    uncertain = False
    for token in tokens:
        alg, sep, digest = token.partition("-")
        if not sep or alg not in SRI_ALGORITHMS:
            continue
        if "?" in digest:  # Do not guess browser semantics for integrity options.
            uncertain = True
            continue
        if not re.fullmatch(r"[A-Za-z0-9+/_-]+={0,2}", digest):
            continue
        try:
            value = base64.b64decode(
                digest + "=" * (-len(digest) % 4), altchars=b"-_", validate=True
            )
        except (ValueError, TypeError):
            continue
        if len(value) == SRI_ALGORITHMS[alg]:
            supported.setdefault(alg, set()).add(
                base64.b64encode(value).decode("ascii")
            )
    if uncertain or not supported:
        return {
            "status": "invalid_or_unsupported",
            "algorithm": None,
            "expected": [],
            "actual": None,
            "reason": "No unambiguous supported integrity metadata",
        }
    alg = max(supported, key=SRI_ALGORITHMS.get)
    expected = sorted(supported[alg])
    actual = (digests or {}).get(alg)
    status = (
        "not_checked"
        if actual is None
        else (
            "match"
            if any(hmac.compare_digest(actual, value) for value in expected)
            else "mismatch"
        )
    )
    return {"status": status, "algorithm": alg, "expected": expected, "actual": actual}


def service_worker_references(body, base_url, *, deadline=None):
    """Recognize syntactic navigator.serviceWorker.register calls; do not fetch the worker."""
    if len(body) > 512 * 1024:
        return {"status": "partial", "references": []}
    deadline = min(
        deadline if deadline is not None else float("inf"), monotonic() + 0.7
    )
    if monotonic() >= deadline:
        return {"status": "partial", "references": []}
    try:
        from tree_sitter import Parser

        source = source_utf8(body)
        tree = Parser(javascript_language()).parse(source)
    except (ImportError, OSError, ValueError, RuntimeError, TypeError, UnicodeError):
        return {"status": "unavailable", "references": []}
    refs, stack, count = [], [tree.root_node], 0
    incomplete = tree.root_node.has_error
    while stack:
        if (
            count >= MAX_SW_NODES
            or monotonic() >= deadline
            or len(refs) >= MAX_SW_REFERENCES
        ):
            incomplete = True
            break
        node = stack.pop()
        count += 1
        if node.type == "call_expression" and not node.has_error:
            if normalized_path(node.child_by_field_name("function"), source) == (
                "navigator",
                "serviceWorker",
                "register",
            ):
                args = node.child_by_field_name("arguments")
                first = (
                    next(
                        (
                            args.named_child(i)
                            for i in range(min(args.named_child_count, 8))
                            if args.named_child(i).type != "comment"
                        ),
                        None,
                    )
                    if args
                    else None
                )
                url = None
                if (
                    first is not None
                    and first.type == "string"
                    and first.end_byte - first.start_byte <= 4098
                ):
                    literal = source[first.start_byte + 1 : first.end_byte - 1]
                    if b"\\" not in literal:
                        parsed = parse_http_url(
                            literal.decode("utf-8", errors="replace"), base_url
                        )
                        if parsed:
                            url = display_reference(parsed)
                refs.append(
                    {
                        "kind": "literal" if url else "dynamic_or_unsupported",
                        "url": url,
                        "line": node.start_point.row + 1,
                    }
                )
        # Do not allocate more traversal entries than the remaining node budget.
        available = MAX_SW_NODES - count - len(stack)
        if node.named_child_count > available:
            incomplete = True
        for i in range(min(node.named_child_count, max(available, 0)) - 1, -1, -1):
            child = node.named_child(i)
            if child is not None:
                stack.append(child)
    return {"status": "partial" if incomplete else "ok", "references": refs}
