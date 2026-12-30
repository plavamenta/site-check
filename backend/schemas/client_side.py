"""Static HTML and resource intelligence response data."""

from typing import Literal

from schemas.report import AnalysisData, TimedAnalysisData

Scope = Literal["same_origin", "cross_origin"]
Protocol = Literal["HTTP", "HTTPS"]


class HTMLScript(AnalysisData):
    kind: Literal["inline", "external", "unsupported_reference"]
    script_type: Literal["classic", "module", "other"]
    url: str | None
    hostname: str | None
    scope: Scope | None
    integrity: Literal["not_applicable", "declared", "not_declared"]


class ExternalHost(AnalysisData):
    hostname: str
    references: int
    types: list[str]


class HTMLReference(AnalysisData):
    url: str
    hostname: str
    tag: str
    attribute: str


class HTMLDependency(HTMLReference):
    integrity: str
    references: int


class HTMLForm(AnalysisData):
    method: str
    action: str | None
    hostname: str | None
    status: str
    cross_origin: bool | None


class EventHandler(AnalysisData):
    tag: str
    attribute: str


class MetaRefresh(AnalysisData):
    delay_seconds: int | float | None
    status: str
    url: str | None
    hostname: str | None
    scope: Scope | None
    protocol: Protocol | None


class LibraryHint(AnalysisData):
    name: str
    version_hint: str | None
    url: str
    scope: Scope
    confidence: str
    references: int


class Iframe(AnalysisData):
    kind: str
    url: str | None
    scope: Scope | None
    sandbox_declared: bool
    sandbox_tokens: list[str]
    permissions_declared: bool
    referrer_policy: str | None
    loading: str


class TrackingReference(AnalysisData):
    service: str
    hostname: str
    url: str
    tag: str
    references: int


class WebSocketReference(AnalysisData):
    type: Literal["websocket"]
    value: str
    address_scope: str | None
    scheme: str | None
    port: int | None
    host: str | None
    redacted: bool
    references: int


class HTMLAnalysisData(TimedAnalysisData):
    hostname: str
    target_url: str | None
    page_url: str | None
    source: str
    status: Literal["ok", "partial"]
    http_status: int | None
    redirect_count: int
    start_protocol: Protocol | None
    last_attempted_url: str | None
    failure_stage: str | None
    final_protocol: Protocol | None
    http_fallback: bool
    https_downgrade: bool
    summary: dict[str, int] | None
    scripts: list[HTMLScript]
    external_hosts: list[ExternalHost]
    mixed_content: list[HTMLReference]
    forms: list[HTMLForm]
    event_handlers: list[EventHandler]
    meta_refresh: list[MetaRefresh]
    dependencies: list[HTMLDependency]
    libraries: list[LibraryHint]
    iframes: list[Iframe]
    tracking: list[TrackingReference]
    websockets: list[WebSocketReference]
    truncated: bool
    error: str | None
    note: str | None
    cache_ttl: int


class IntegrityData(AnalysisData):
    status: Literal[
        "not_declared",
        "unavailable",
        "invalid_or_unsupported",
        "not_checked",
        "match",
        "mismatch",
    ]
    algorithm: str | None
    expected: list[str]
    actual: str | None
    reason: str | None = None


class ResourceScript(AnalysisData):
    index: int
    reference_id: str | None
    script_type: str
    url: str | None
    scope: Scope | Literal["unknown"]
    status: str
    reason: str | None
    sha256: str | None
    size_bytes: int | None
    http_status: int | None
    final_url: str | None
    integrity: IntegrityData


class ExternalResource(AnalysisData):
    kind: Literal["image", "stylesheet"]
    url: str
    status: str
    reason: str | None
    http_status: int | None = None
    final_url: str | None = None


class DependencyHint(AnalysisData):
    name: str
    package: str
    version: str | None
    eligible: bool
    basis: str


class ServiceWorkerReference(AnalysisData):
    script: str
    kind: Literal["literal", "dynamic_or_unsupported"]
    url: str | None
    line: int


class AdvisoryResult(AnalysisData):
    package: str
    version: str
    advisory_ids: list[str]
    status: Literal["matches", "no_matches", "partial"]


class AdvisoryData(AnalysisData):
    source: str
    status: Literal[
        "not_checked", "no_data", "ok", "partial", "unavailable", "rate_limited"
    ]
    results: list[AdvisoryResult]
    checked_at: str | None = None
    cached: bool | None = None
    reason: str | None = None
    omitted: int | None = None


class ResourceAnalysisData(TimedAnalysisData):
    hostname: str
    target_url: str
    page_url: str | None
    page_id: str | None
    status: Literal[
        "ok", "partial", "no_data", "unavailable", "blocked", "rate_limited", "error"
    ]
    http_status: int | None
    include_third_party: bool
    scripts: list[ResourceScript]
    external_resources: list[ExternalResource]
    dependencies: list[DependencyHint]
    service_workers: list[ServiceWorkerReference]
    service_worker_status: Literal["ok", "partial", "unavailable"]
    inventory_complete: bool
    summary: dict[str, int] | None
    warnings: list[str]
    error: str | None
    advisories: AdvisoryData
