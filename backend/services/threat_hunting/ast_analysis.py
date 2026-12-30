"""Bounded JavaScript syntax analysis; no execution, network or data flow.

Only structural metrics and fixed API-observation labels leave the worker.
Tree-sitter's syntax recovery is explicitly reported as incomplete coverage.
"""

import re
from collections import Counter
from functools import lru_cache
from time import monotonic

from services.threat_hunting.obfuscation import ObfuscationFeatures
from services.threat_hunting.obfuscation import unavailable as obfuscation_unavailable

AST_MAX_NODES = 150_000
AST_SECONDS_PER_SCRIPT = 2.0
AST_MAX_BYTES = 512 * 1024

# Fixed feature names and observation identifiers: suitable for later datasets.
FUNCTION_TYPES = {
    "function_declaration",
    "function_expression",
    "generator_function",
    "generator_function_declaration",
    "arrow_function",
    "method_definition",
}
LOOP_TYPES = {"for_statement", "for_in_statement", "while_statement", "do_statement"}
BRANCH_TYPES = {"if_statement", "switch_statement", "ternary_expression"}
ASSIGNMENT_TYPES = {"assignment_expression", "augmented_assignment_expression"}
METRIC_FIELDS = (
    "nodes",
    "named_nodes",
    "max_depth",
    "functions",
    "calls",
    "constructors",
    "strings",
    "identifiers",
    "assignments",
    "loops",
    "branches",
    "imports",
    "error_nodes",
    "missing_nodes",
)

# A syntactic match is an observation, not proof of invocation of the built-in
# function (identifiers can be shadowed) nor a malware signature.
RULES = {
    "eval": ("eval", "dynamic_code"),
    "function_constructor": ("Function", "dynamic_code"),
    "string_timeout": ("setTimeout (string)", "dynamic_code"),
    "string_interval": ("setInterval (string)", "dynamic_code"),
    "atob": ("atob", "decoding"),
    "from_char_code": ("String.fromCharCode", "decoding"),
    "from_code_point": ("String.fromCodePoint", "decoding"),
    "decode_uri_component": ("decodeURIComponent", "decoding"),
    "unescape": ("unescape", "decoding"),
    "fetch": ("fetch", "network"),
    "xhr": ("XMLHttpRequest", "network"),
    "websocket": ("WebSocket", "network"),
    "event_source": ("EventSource", "network"),
    "send_beacon": ("navigator.sendBeacon", "network"),
    "dynamic_import": ("import()", "loading"),
    "document_write": ("document.write", "dom"),
    "document_writeln": ("document.writeln", "dom"),
    "insert_adjacent_html": ("insertAdjacentHTML", "dom"),
    "inner_html": ("innerHTML assignment", "dom"),
    "outer_html": ("outerHTML assignment", "dom"),
    "document_cookie": ("document.cookie access", "storage"),
    "local_storage": ("localStorage method", "storage"),
    "session_storage": ("sessionStorage method", "storage"),
}
CALLS = {
    "eval": "eval",
    "Function": "function_constructor",
    "atob": "atob",
    "String.fromCharCode": "from_char_code",
    "String.fromCodePoint": "from_code_point",
    "decodeURIComponent": "decode_uri_component",
    "unescape": "unescape",
    "fetch": "fetch",
    "XMLHttpRequest": "xhr",
    "WebSocket": "websocket",
    "EventSource": "event_source",
    "navigator.sendBeacon": "send_beacon",
    "document.write": "document_write",
    "document.writeln": "document_writeln",
    "import": "dynamic_import",
}
STORAGE_METHODS = {"getItem", "setItem", "removeItem", "clear", "key"}
GLOBAL_ROOTS = {"window", "globalThis", "self"}
IDENTIFIER = re.compile(rb"[a-zA-Z_$][a-zA-Z0-9_$]{0,63}")


@lru_cache(maxsize=1)
def javascript_language():
    # Load lazily so missing optional parser wheels do not prevent the API,
    # script hash collection or previous literal scans from starting.
    import tree_sitter_javascript
    from tree_sitter import Language

    return Language(tree_sitter_javascript.language())


def unavailable(reason):
    return {
        "status": "unavailable",
        "reason": reason,
        "metrics": None,
        "node_types": {},
        "observations": [],
        "has_parse_errors": None,
        "limited": False,
        "obfuscation": obfuscation_unavailable(reason),
    }


def identifier(node, source):
    if node is None or node.end_byte - node.start_byte > 66:
        return None
    data = source[node.start_byte : node.end_byte]
    if node.type == "string":
        # Recognize only an unescaped simple property string, not arbitrary
        # expressions or computed/decoded property values.
        if len(data) < 2 or data[:1] not in (b"'", b'"') or data[-1:] != data[:1]:
            return None
        data = data[1:-1]
    elif node.type not in {"identifier", "property_identifier", "import"}:
        return None
    return data.decode("ascii") if IDENTIFIER.fullmatch(data) else None


def member_path(node, source, depth=0):
    """Recognize direct syntactic names and simple dotted/literal properties."""
    if node is None or depth >= 6:
        return None
    direct = identifier(node, source)
    if direct and node.type != "string":
        return (direct,)
    if node.type == "parenthesized_expression" and node.named_child_count == 1:
        return member_path(node.named_child(0), source, depth + 1)
    if node.type not in {"member_expression", "subscript_expression"}:
        return None
    obj = node.child_by_field_name("object")
    prop = node.child_by_field_name(
        "property" if node.type == "member_expression" else "index"
    )
    # foo[bar] is a dynamic expression, not a literal property named bar.
    if node.type == "subscript_expression" and (prop is None or prop.type != "string"):
        return None
    parent = member_path(obj, source, depth + 1)
    name = identifier(prop, source)
    return (*parent, name) if parent and name else None


def normalized_path(node, source):
    path = member_path(node, source)
    if path and len(path) > 1 and path[0] in GLOBAL_ROOTS:
        return path[1:]
    return path


def observation_for(node, source):
    if node.has_error:
        return None
    kind = node.type
    if kind in {"call_expression", "new_expression"}:
        callee = node.child_by_field_name(
            "function" if kind == "call_expression" else "constructor"
        )
        path = normalized_path(callee, source)
        if not path:
            return None
        name = ".".join(path)
        if name in CALLS:
            return CALLS[name]
        if name in {"setTimeout", "setInterval"} and kind == "call_expression":
            args = node.child_by_field_name("arguments")
            if args is not None and args.named_child_count:
                first = args.named_child(0)
                # Limit inspection of leading comments to keep per-node work bounded.
                for index in range(1, min(args.named_child_count, 9)):
                    if first is None or first.type != "comment":
                        break
                    first = args.named_child(index)
                if first is not None and first.type in {"string", "template_string"}:
                    return (
                        "string_timeout" if name == "setTimeout" else "string_interval"
                    )
        if (
            len(path) >= 2
            and path[-1] == "insertAdjacentHTML"
            and kind == "call_expression"
        ):
            return "insert_adjacent_html"
        if (
            len(path) == 2
            and path[0] in {"localStorage", "sessionStorage"}
            and path[1] in STORAGE_METHODS
        ):
            return "local_storage" if path[0] == "localStorage" else "session_storage"
    elif kind in ASSIGNMENT_TYPES:
        target = normalized_path(node.child_by_field_name("left"), source)
        if target and len(target) >= 2:
            if target[-1] == "innerHTML":
                return "inner_html"
            if target[-1] == "outerHTML":
                return "outer_html"
    elif kind in {"member_expression", "subscript_expression"}:
        if normalized_path(node, source) == ("document", "cookie"):
            return "document_cookie"
    return None


def source_utf8(body):
    encoding = "utf-16" if body.startswith((b"\xff\xfe", b"\xfe\xff")) else "utf-8-sig"
    return body.decode(encoding).encode("utf-8")


def scan_ast(body, *, deadline=None):
    """Return stable features and observations from complete collected bytes."""
    if len(body) > AST_MAX_BYTES:
        return unavailable("Script exceeds AST analysis size limit")
    end = (
        min(deadline, monotonic() + AST_SECONDS_PER_SCRIPT)
        if deadline is not None
        else monotonic() + AST_SECONDS_PER_SCRIPT
    )
    if monotonic() >= end:
        return unavailable("AST analysis time budget reached")
    try:
        from tree_sitter import Parser

        parser = Parser(javascript_language())
    except (ImportError, OSError, TypeError, ValueError, RuntimeError):
        return unavailable("JavaScript AST parser dependency unavailable")
    try:
        source = source_utf8(body)
    except UnicodeError:
        return unavailable("Unsupported JavaScript source encoding")
    try:
        # The progress callback is honored for callable input. The outer
        # collector subprocess timeout provides an additional hard limit.
        tree = parser.parse(
            lambda offset, _point: source[offset : offset + 4096],
            progress_callback=lambda *_: monotonic() >= end,
        )
        if tree is None:
            return unavailable("AST parsing time budget reached")
    except (ValueError, RuntimeError):
        return unavailable("JavaScript parsing could not be completed")

    root = tree.root_node
    cursor = root.walk()
    obfuscation = ObfuscationFeatures(source)
    metrics = dict.fromkeys(METRIC_FIELDS, 0)
    types = Counter()
    observations = {}
    depth = 0
    limited = False
    while True:
        if metrics["nodes"] >= AST_MAX_NODES or monotonic() >= end:
            limited = True
            break
        node = cursor.node
        kind = node.type
        metrics["nodes"] += 1
        metrics["max_depth"] = max(metrics["max_depth"], depth)
        metrics["error_nodes"] += int(node.is_error)
        metrics["missing_nodes"] += int(node.is_missing)
        if node.is_named:
            types[kind] += 1
            if kind in {
                "identifier",
                "string",
                "escape_sequence",
                "subscript_expression",
                "binary_expression",
            }:
                obfuscation.visit(node, source, kind)
            metrics["named_nodes"] += 1
            metrics["functions"] += int(kind in FUNCTION_TYPES)
            metrics["calls"] += int(kind == "call_expression")
            metrics["constructors"] += int(kind == "new_expression")
            metrics["strings"] += int(kind in {"string", "template_string"})
            metrics["identifiers"] += int(kind == "identifier")
            metrics["assignments"] += int(kind in ASSIGNMENT_TYPES)
            metrics["loops"] += int(kind in LOOP_TYPES)
            metrics["branches"] += int(kind in BRANCH_TYPES)
            metrics["imports"] += int(kind == "import_statement")
            rule = (
                observation_for(node, source)
                if kind
                in {
                    "call_expression",
                    "new_expression",
                    "assignment_expression",
                    "augmented_assignment_expression",
                    "member_expression",
                    "subscript_expression",
                }
                else None
            )
            if rule:
                if rule not in observations:
                    label, category = RULES[rule]
                    observations[rule] = {
                        "id": rule,
                        "label": label,
                        "category": category,
                        "first_line": node.start_point.row + 1,
                        "occurrences": 0,
                    }
                observations[rule]["occurrences"] += 1

        if cursor.goto_first_child():
            depth += 1
            continue
        while not cursor.goto_next_sibling():
            if not cursor.goto_parent():
                break
            depth -= 1
        else:
            continue
        break

    has_errors = root.has_error
    reason = (
        "AST traversal time or node limit reached"
        if limited
        else "Parser recovered from syntax errors; observations may be incomplete"
        if has_errors
        else None
    )
    status = "partial" if limited or has_errors else "ok"
    return {
        "status": status,
        "reason": reason,
        "metrics": metrics,
        "node_types": dict(sorted(types.items())),
        "observations": list(observations.values()),
        "has_parse_errors": has_errors,
        "limited": limited,
        "obfuscation": obfuscation.finish(list(observations.values()), status, reason),
    }


def summarize_ast(rows, discovered, collection_incomplete):
    """Aggregate once per unique content hash, independently of URL aliases."""
    unique = {row["sha256"]: row["ast"] for row in rows if row.get("ast") is not None}
    parsed = [scan for scan in unique.values() if scan["metrics"] is not None]
    complete = sum(scan["status"] == "ok" for scan in unique.values())
    partial = sum(scan["status"] == "partial" for scan in unique.values())
    failed = sum(scan["status"] == "unavailable" for scan in unique.values())
    findings = [obs for scan in parsed for obs in scan["observations"]]
    if not discovered and not collection_incomplete:
        status = "no_data"
    elif not parsed:
        status = "unavailable"
    elif collection_incomplete or partial or failed:
        status = "partial"
    else:
        status = "ok"
    return {
        "status": status,
        "parsed_scripts": len(parsed),
        "complete_scripts": complete,
        "partial_scripts": partial,
        "unavailable_scripts": failed,
        "scripts_with_observations": sum(bool(scan["observations"]) for scan in parsed),
        "distinct_patterns": len({obs["id"] for obs in findings}),
        "pattern_occurrences": sum(obs["occurrences"] for obs in findings),
    }
