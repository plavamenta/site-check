from typing import Literal

from pydantic import BaseModel

from schemas.api import APIStatus
from schemas.ioc_reputation import IOCReputationSnapshot


class LocalReference(BaseModel):
    host: str
    category: Literal[
        "local_hostname",
        "loopback",
        "link_local",
        "unspecified",
        "private_ipv4",
        "private_ipv6",
        "shared_ipv4",
    ]
    scheme: Literal["http", "https", "ws", "wss"] | None
    port: int | None
    kind: Literal["url", "literal"]
    first_line: int
    occurrences: int


class LocalScriptScan(BaseModel):
    references: list[LocalReference]
    limited: bool


class LocalNetworkSummary(BaseModel):
    status: Literal["ok", "partial", "no_data"]
    analyzed_scripts: int
    scripts_with_references: int
    distinct_hosts: int
    reference_rows: int
    limited: bool


class ASTObservation(BaseModel):
    id: str
    label: str
    category: Literal[
        "dynamic_code", "decoding", "network", "loading", "dom", "storage"
    ]
    first_line: int
    occurrences: int


class ASTMetrics(BaseModel):
    nodes: int
    named_nodes: int
    max_depth: int
    functions: int
    calls: int
    constructors: int
    strings: int
    identifiers: int
    assignments: int
    loops: int
    branches: int
    imports: int
    error_nodes: int
    missing_nodes: int


class ASTScriptScan(BaseModel):
    status: Literal["ok", "partial", "unavailable"]
    reason: str | None
    metrics: ASTMetrics | None
    node_types: dict[str, int]
    observations: list[ASTObservation]
    has_parse_errors: bool | None
    limited: bool


class ASTSummary(BaseModel):
    status: Literal["ok", "partial", "unavailable", "no_data"]
    parsed_scripts: int
    complete_scripts: int
    partial_scripts: int
    unavailable_scripts: int
    scripts_with_observations: int
    distinct_patterns: int
    pattern_occurrences: int


class ObfuscationIndicator(BaseModel):
    id: str
    label: str
    category: Literal["layout", "strings", "encoding", "structure"]
    criterion: str
    first_line: int
    occurrences: int


class ObfuscationMetrics(BaseModel):
    source_bytes: int
    source_entropy: float
    max_line_bytes: int
    long_lines: int
    quoted_strings: int
    max_string_bytes: int
    max_literal_entropy: float | None
    long_strings: int
    high_entropy_strings: int
    base64_like_strings: int
    hex_like_strings: int
    hex_escapes: int
    unicode_escapes: int
    identifier_occurrences: int
    short_identifiers: int
    short_identifier_ratio: float | None
    computed_property_accesses: int
    literal_concat_expressions: int
    dynamic_code_calls: int
    decoding_calls: int


class ObfuscationScriptScan(BaseModel):
    schema_version: Literal[1]
    status: Literal["ok", "partial", "unavailable"]
    reason: str | None
    metrics: ObfuscationMetrics | None
    indicators: list[ObfuscationIndicator]


class ObfuscationSummary(BaseModel):
    schema_version: Literal[1]
    status: Literal["ok", "partial", "unavailable", "no_data"]
    analyzed_scripts: int
    complete_scripts: int
    partial_scripts: int
    unavailable_scripts: int
    scripts_with_indicators: int
    distinct_indicators: int


class YARARuleMetadata(BaseModel):
    namespace: str
    rule: str
    title: str
    description: str
    classification: Literal["heuristic", "signature", "unspecified"]
    priority: Literal["informational", "low", "medium", "high", "unspecified"]
    confidence: Literal["low", "medium", "high", "unspecified"]
    tags: list[str]
    category: str | None = None
    author: str | None = None
    reference: str | None = None
    license: str | None = None
    license_url: str | None = None
    version: str | None = None


class YARAOffsetSample(BaseModel):
    offset: int
    length: int


class YARAPatternEvidence(BaseModel):
    pattern: str
    occurrences: int
    samples: list[YARAOffsetSample]


class YARAMatch(YARARuleMetadata):
    evidence: list[YARAPatternEvidence]


class YARAScriptScan(BaseModel):
    status: Literal["ok", "unavailable"]
    reason: str | None
    ruleset_sha256: str | None
    matches: list[YARAMatch]
    evidence_limited: bool


class YARARuleset(BaseModel):
    ruleset_sha256: str
    engine: Literal["YARA-X"]
    engine_version: str
    rules_loaded: int
    rules: list[YARARuleMetadata]


class YARASummary(BaseModel):
    status: Literal["ok", "partial", "unavailable", "no_data"]
    ruleset: YARARuleset | None
    scanned_scripts: int
    unavailable_scripts: int
    scripts_with_matches: int
    distinct_rules_matched: int
    rule_matches: int
    evidence_limited: bool


FindingSource = Literal["local_network", "ast", "obfuscation", "yara"]
FindingCoverage = Literal["ok", "partial", "unavailable"]


class ThreatFinding(BaseModel):
    id: str
    source: FindingSource
    rule_id: str
    title: str
    description: str
    category: str
    classification: Literal["observation", "heuristic", "signature", "unspecified"]
    review_priority: Literal["informational", "low", "medium", "high", "unspecified"]
    confidence: Literal["low", "medium", "high", "unspecified"]
    source_status: FindingCoverage
    first_line: int | None
    occurrences: int | None
    local_reference: LocalReference | None
    matched_patterns: int | None
    first_sampled_offset: int | None
    rule_category: str | None = None
    rule_author: str | None = None
    rule_reference: str | None = None
    rule_license: str | None = None
    rule_license_url: str | None = None
    rule_version: str | None = None


class FindingScriptReference(BaseModel):
    index: int
    kind: Literal["inline", "external"]
    url: str | None
    scope: Literal["inline", "same_origin", "cross_origin", "unknown"]
    occurrences: int


class ThreatFindingScript(BaseModel):
    sha256: str
    size_bytes: int
    references: list[FindingScriptReference]
    coverage: dict[FindingSource, FindingCoverage]
    coverage_status: FindingCoverage
    yara_ruleset_sha256: str | None
    findings: list[ThreatFinding]
    sources_with_findings: list[FindingSource]
    has_rule_matches: bool


class ThreatFindingsSummary(BaseModel):
    schema_version: Literal[1]
    status: Literal["ok", "partial", "unavailable", "no_data"]
    unique_scripts: int
    scripts_with_findings: int
    scripts_with_rule_matches: int
    scripts_with_only_observations: int
    fully_inspected_without_findings: int
    multi_source_scripts: int
    incomplete_scripts: int
    uncollected_references: int
    finding_records: int
    source_counts: dict[FindingSource, int]
    scripts: list[ThreatFindingScript]


IOCType = Literal["domain", "ipv4", "ipv6", "url", "websocket", "md5", "sha1", "sha256"]
IOCContext = Literal["url_reference", "url_host", "quoted_host", "hash_label"]


class IOCIdentity(BaseModel):
    type: IOCType
    value: str
    address_scope: (
        Literal["public", "non_public", "local", "special_use", "unresolved"] | None
    )
    scheme: Literal["http", "https", "ws", "wss"] | None
    port: int | None
    host: str | None
    redacted: bool


class IOCScriptIndicator(IOCIdentity):
    first_line: int
    occurrences: int
    contexts: list[IOCContext]


class IOCScriptScan(BaseModel):
    status: Literal["ok", "partial", "unavailable"]
    reason: str | None
    indicators: list[IOCScriptIndicator]
    limited: bool


class IOCEvidence(BaseModel):
    sha256: str
    first_line: int
    occurrences: int
    contexts: list[IOCContext]
    scan_status: Literal["ok", "partial", "unavailable"]
    redacted: bool


class IOCIndicator(IOCIdentity):
    occurrences: int
    script_count: int
    evidence: list[IOCEvidence]


class IOCSummary(BaseModel):
    schema_version: Literal[1]
    status: Literal["ok", "partial", "unavailable", "no_data"]
    analyzed_scripts: int
    partial_scripts: int
    unavailable_scripts: int
    scripts_with_indicators: int
    distinct_indicators: int
    uncollected_references: int
    type_counts: dict[IOCType, int]
    limited: bool
    indicators: list[IOCIndicator]


class ScriptEntry(BaseModel):
    index: int
    occurrences: int
    kind: Literal["inline", "external"]
    script_type: Literal["classic", "module"]
    scope: Literal["inline", "same_origin", "cross_origin", "unknown"]
    hostname: str | None
    url: str | None
    final_url: str | None
    sha256: str | None
    size_bytes: int | None
    hash_basis: Literal["response_bytes", "inline_utf8"] | None
    status: Literal["collected", "skipped", "blocked", "unavailable", "truncated"]
    reason: str | None
    local_network: LocalScriptScan | None = None
    ast: ASTScriptScan | None = None
    obfuscation: ObfuscationScriptScan | None = None
    yara: YARAScriptScan | None = None
    ioc: IOCScriptScan | None = None


class ScriptSummary(BaseModel):
    discovered: int
    collected: int
    unique_contents: int
    not_collected: int
    inline: int
    third_party: int


class ScriptInventoryData(BaseModel):
    hostname: str
    target_url: str
    page_url: str | None
    http_status: int | None
    include_third_party: bool
    status: APIStatus
    summary: ScriptSummary | None
    local_network: LocalNetworkSummary | None = None
    ast: ASTSummary | None = None
    obfuscation: ObfuscationSummary | None = None
    yara: YARASummary | None = None
    threat_findings: ThreatFindingsSummary | None = None
    ioc: IOCSummary | None = None
    ioc_reputation: IOCReputationSnapshot | None = None
    scripts: list[ScriptEntry]
    truncated: bool
