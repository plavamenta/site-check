"""Static, explainable obfuscation-related features from the existing AST walk.

Thresholds are heuristic indicators, not signatures or malware classifications.
Text is never decoded into a payload, executed, exported or retained.
"""

import math
import re
from collections import Counter

SCHEMA_VERSION = 1
RULES = {
    "long_line": ("Long source line", "layout", "Source line ≥ 2,000 UTF-8 bytes"),
    "long_string": (
        "Long string literal",
        "strings",
        "Quoted literal ≥ 256 source bytes",
    ),
    "high_entropy_string": (
        "High-entropy string literal",
        "strings",
        "Quoted literal ≥ 64 bytes and entropy ≥ 4.5 bits/byte",
    ),
    "base64_like": (
        "Base64-like string",
        "encoding",
        "≥ 64 bytes, Base64 alphabet/length and mixed character classes; shape only",
    ),
    "hex_like": (
        "Hex-like string",
        "encoding",
        "Even-length hexadecimal literal ≥ 64 bytes; shape only",
    ),
    "escape_density": (
        "Repeated hexadecimal or Unicode escapes",
        "encoding",
        "At least 8 hexadecimal/Unicode escape nodes",
    ),
    "short_identifier_density": (
        "High short-identifier ratio",
        "structure",
        "≥ 100 identifier occurrences; ≥ 70% at most 2 ASCII characters",
    ),
    "dynamic_and_decoding": (
        "Dynamic-code and decoding APIs coexist",
        "structure",
        "Both API categories observed in the same script; no data-flow claim",
    ),
}
METRIC_FIELDS = (
    "source_bytes",
    "source_entropy",
    "max_line_bytes",
    "long_lines",
    "quoted_strings",
    "max_string_bytes",
    "max_literal_entropy",
    "long_strings",
    "high_entropy_strings",
    "base64_like_strings",
    "hex_like_strings",
    "hex_escapes",
    "unicode_escapes",
    "identifier_occurrences",
    "short_identifiers",
    "short_identifier_ratio",
    "computed_property_accesses",
    "literal_concat_expressions",
    "dynamic_code_calls",
    "decoding_calls",
)
HEX = re.compile(rb"[0-9a-fA-F]+")
B64 = re.compile(rb"[A-Za-z0-9+/_-]+={0,2}")
SHORT_ID = re.compile(rb"[A-Za-z_$][A-Za-z0-9_$]?")
B64_CLASSES = tuple(
    re.compile(pattern) for pattern in (rb"[A-Z]", rb"[a-z]", rb"[0-9]", rb"[+/_-]")
)


def entropy(data):
    """Shannon entropy of bytes, in bits per byte (0–8)."""
    if not data:
        return 0.0
    size = len(data)
    return -sum(
        (count / size) * math.log2(count / size) for count in Counter(data).values()
    )


def base64_like(data):
    # A shape check only; no content decoding. Reject a mixture of standard
    # and URL-safe alphabets, invalid padding/length, and plain letter strings.
    if len(data) < 64 or not B64.fullmatch(data):
        return False
    standard = b"+" in data or b"/" in data
    urlsafe = b"-" in data or b"_" in data
    if standard and urlsafe:
        return False
    if data.endswith(b"="):
        if len(data) % 4:
            return False
    elif len(data) % 4 == 1:
        return False
    classes = sum(bool(pattern.search(data)) for pattern in B64_CLASSES)
    return classes >= 3


def unavailable(reason):
    return {
        "schema_version": SCHEMA_VERSION,
        "status": "unavailable",
        "reason": reason,
        "metrics": None,
        "indicators": [],
    }


class ObfuscationFeatures:
    """Collect features during the same bounded Tree-sitter traversal."""

    def __init__(self, source):
        self.metrics = dict.fromkeys(METRIC_FIELDS, 0)
        self.metrics["max_literal_entropy"] = None
        self.metrics["short_identifier_ratio"] = None
        self.indicators = {}
        self.first_escape_line = None
        self.first_short_line = None
        self.metrics["source_bytes"] = len(source)
        self.metrics["source_entropy"] = round(entropy(source), 4)
        for line_number, line in enumerate(source.split(b"\n"), 1):
            length = len(line)
            self.metrics["max_line_bytes"] = max(self.metrics["max_line_bytes"], length)
            if length >= 2000:
                self.metrics["long_lines"] += 1
                self.record("long_line", line_number)

    def record(self, rule, line, count=1):
        if rule not in self.indicators:
            label, category, criterion = RULES[rule]
            self.indicators[rule] = {
                "id": rule,
                "label": label,
                "category": category,
                "criterion": criterion,
                "first_line": line,
                "occurrences": 0,
            }
        self.indicators[rule]["occurrences"] += count

    def visit(self, node, source, kind):
        m = self.metrics
        if kind == "identifier":
            m["identifier_occurrences"] += 1
            if node.end_byte - node.start_byte <= 2 and SHORT_ID.fullmatch(
                source[node.start_byte : node.end_byte]
            ):
                m["short_identifiers"] += 1
                if self.first_short_line is None:
                    self.first_short_line = node.start_point.row + 1
        elif kind == "string" and not node.has_error:
            # Ordinary quoted literals are disjoint. Do not rescan nested
            # template expressions or decode JavaScript escape sequences.
            length = max(0, node.end_byte - node.start_byte - 2)
            m["quoted_strings"] += 1
            m["max_string_bytes"] = max(m["max_string_bytes"], length)
            if length >= 256:
                m["long_strings"] += 1
                self.record("long_string", node.start_point.row + 1)
            if length >= 64:
                data = source[node.start_byte + 1 : node.end_byte - 1]
                value = entropy(data)
                old_max = m["max_literal_entropy"]
                m["max_literal_entropy"] = round(max(value, old_max or 0), 4)
                if value >= 4.5:
                    m["high_entropy_strings"] += 1
                    self.record("high_entropy_string", node.start_point.row + 1)
                if len(data) % 2 == 0 and HEX.fullmatch(data):
                    m["hex_like_strings"] += 1
                    self.record("hex_like", node.start_point.row + 1)
                elif base64_like(data):
                    m["base64_like_strings"] += 1
                    self.record("base64_like", node.start_point.row + 1)
        elif kind == "escape_sequence":
            prefix = source[node.start_byte : node.start_byte + 2]
            if prefix in (b"\\x", b"\\u"):
                m["hex_escapes" if prefix == b"\\x" else "unicode_escapes"] += 1
                if self.first_escape_line is None:
                    self.first_escape_line = node.start_point.row + 1
        elif kind == "subscript_expression" and not node.has_error:
            index = node.child_by_field_name("index")
            if index is not None and index.type not in {"string", "number"}:
                m["computed_property_accesses"] += 1
        elif kind == "binary_expression" and not node.has_error:
            operator = node.child_by_field_name("operator")
            if operator is not None and operator.type == "+":
                left, right = (
                    node.child_by_field_name("left"),
                    node.child_by_field_name("right"),
                )
                if any(
                    child is not None and child.type in {"string", "template_string"}
                    for child in (left, right)
                ):
                    m["literal_concat_expressions"] += 1

    def finish(self, observations, status, reason):
        m = self.metrics
        if m["identifier_occurrences"]:
            ratio = m["short_identifiers"] / m["identifier_occurrences"]
            m["short_identifier_ratio"] = round(ratio, 4)
            if m["identifier_occurrences"] >= 100 and ratio >= 0.7:
                self.record(
                    "short_identifier_density",
                    self.first_short_line,
                    m["short_identifiers"],
                )
        escapes = m["hex_escapes"] + m["unicode_escapes"]
        if escapes >= 8:
            self.record("escape_density", self.first_escape_line, escapes)
        dynamic = [obs for obs in observations if obs["category"] == "dynamic_code"]
        decoding = [obs for obs in observations if obs["category"] == "decoding"]
        m["dynamic_code_calls"] = sum(obs["occurrences"] for obs in dynamic)
        m["decoding_calls"] = sum(obs["occurrences"] for obs in decoding)
        if dynamic and decoding:
            self.record(
                "dynamic_and_decoding",
                min(obs["first_line"] for obs in dynamic + decoding),
            )
        return {
            "schema_version": SCHEMA_VERSION,
            "status": status,
            "reason": reason,
            "metrics": m,
            "indicators": list(self.indicators.values()),
        }


def summarize_obfuscation(rows, discovered, collection_incomplete):
    """Summarize only unique collected content, even if referenced repeatedly."""
    unique = {
        row["sha256"]: row["obfuscation"]
        for row in rows
        if row.get("obfuscation") is not None
    }
    analyzed = [scan for scan in unique.values() if scan["metrics"] is not None]
    complete = sum(scan["status"] == "ok" for scan in unique.values())
    partial = sum(scan["status"] == "partial" for scan in unique.values())
    failed = sum(scan["status"] == "unavailable" for scan in unique.values())
    if not discovered and not collection_incomplete:
        status = "no_data"
    elif not analyzed:
        status = "unavailable"
    elif collection_incomplete or partial or failed:
        status = "partial"
    else:
        status = "ok"
    return {
        "schema_version": SCHEMA_VERSION,
        "status": status,
        "analyzed_scripts": len(analyzed),
        "complete_scripts": complete,
        "partial_scripts": partial,
        "unavailable_scripts": failed,
        "scripts_with_indicators": sum(bool(scan["indicators"]) for scan in analyzed),
        "distinct_indicators": len(
            {indicator["id"] for scan in analyzed for indicator in scan["indicators"]}
        ),
    }
