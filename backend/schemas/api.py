"""Public API contract. Analysis-specific findings remain in data."""

from datetime import datetime
from enum import Enum
from typing import Annotated, Any, Generic, Literal, TypeVar

from pydantic import (
    AwareDatetime,
    BaseModel,
    ConfigDict,
    Field,
    StrictBool,
    StrictStr,
    model_validator,
)

Payload = TypeVar("Payload")


class APIStatus(str, Enum):
    OK = "ok"
    PARTIAL = "partial"
    NO_DATA = "no_data"
    UNAVAILABLE = "unavailable"
    BLOCKED = "blocked"
    RATE_LIMITED = "rate_limited"
    ERROR = "error"


class APIError(BaseModel):
    model_config = ConfigDict(extra="forbid")
    code: Annotated[StrictStr, Field(min_length=1)]
    message: Annotated[StrictStr, Field(min_length=1)]


class APIResponse(BaseModel, Generic[Payload]):
    model_config = ConfigDict(extra="forbid")
    status: APIStatus
    target: StrictStr | None
    source: Annotated[StrictStr, Field(min_length=1)]
    checked_at: AwareDatetime
    # Null means cache provenance is not reported by the service.
    cached: StrictBool | None
    data: Payload
    warnings: list[StrictStr]
    error: APIError | None

    @model_validator(mode="after")
    def validate_outcome(self):
        failed = self.status in {
            APIStatus.UNAVAILABLE,
            APIStatus.BLOCKED,
            APIStatus.RATE_LIMITED,
            APIStatus.ERROR,
        }
        if failed != (self.error is not None):
            raise ValueError(
                "Terminal failures require an error; other outcomes do not"
            )
        return self


ReportResponse = APIResponse[dict[str, Any]]
API_ERROR_RESPONSES = {
    code: {"model": ReportResponse, "description": description}
    for code, description in {
        400: "Invalid request",
        403: "Blocked request",
        404: "Not found",
        409: "Snapshot changed",
        422: "Invalid request parameters",
        429: "Rate limited",
        500: "Unexpected server error",
        503: "Service unavailable",
    }.items()
}


class ScopeData(BaseModel):
    target_hostname: str
    registered_domain: str
    default_scope: str
    allowed_scopes: list[str]


class ResolverData(BaseModel):
    resolver: str
    server: str
    ipv4: list[str]
    ipv6: list[str]
    errors: dict[str, str]
    response_time: float | None


class DNSComparisonData(BaseModel):
    model_config = ConfigDict(extra="allow")
    domain: str
    resolvers: list[ResolverData]
    unique_ipv4: list[str]
    unique_ipv6: list[str]
    different_responses: bool | None


class DiscoveryData(BaseModel):
    domain: str
    public_addresses: list[str]
    resolution_status: APIStatus


class DNSRecordData(BaseModel):
    type: str
    name: str
    values: list[str]
    ttl: int | None
    status: str
    error: str | None


class DNSRecordsData(BaseModel):
    model_config = ConfigDict(extra="allow")
    domain: str
    resolver: str
    resolver_name: str
    resolver_address: str | None
    queried_at: datetime
    records: list[DNSRecordData]


class DNSVerificationData(BaseModel):
    total_checked: int
    results: list[dict[str, Any]]


class HealthData(BaseModel):
    message: str


class SubdomainsData(BaseModel):
    model_config = ConfigDict(extra="allow")
    domain: str
    registered_domain: str
    recursive: bool
    total_found: int
    retained_count: int
    total_matching: int
    page: int
    page_size: int
    total_pages: int
    snapshot_id: str | None
    source_counts: dict[str, int]
    dynamic_count: int
    subdomains: list[str]
    details: dict[str, list[str]]
    truncated: bool
    error: str | None


class DomainData(BaseModel):
    model_config = ConfigDict(extra="allow")
    domain: str
    ipv4: list[str]
    ipv6: list[str]
    dns_records: dict[str, list[str]]
    dns_errors: dict[str, str]
    dns_address_status: dict[str, APIStatus]
    public_addresses: list[str]
    registration: dict[str, Any]
    endpoints: list[dict[str, Any]]
    hosting: dict[str, Any]
    dns_comparison: DNSComparisonData


class ReverseIPResolution(BaseModel):
    domain: str
    resolver: str | None
    last_seen: datetime | None


class ReverseIPData(BaseModel):
    model_config = ConfigDict(extra="allow")
    ip: str
    total_found: int
    total_records: int | None
    domains: list[str]
    resolutions: list[ReverseIPResolution]
    potentially_truncated: bool
    next_cursor: str | None
    skipped_records: int


class ReverseIPVerificationRow(BaseModel):
    model_config = ConfigDict(extra="allow")
    domain: str
    status: str
    ipv4: list[str]
    ipv6: list[str]
    errors: dict[str, str]
    verified_at: datetime
    association: Literal["match", "different_ip", "not_resolved", "inconclusive"]


class ReverseIPVerificationData(BaseModel):
    ip: str
    total_checked: int
    results: list[ReverseIPVerificationRow]


class ThreatFoxIOC(BaseModel):
    id: str
    indicator: str
    ioc_type: Literal["domain", "ip:port", "url"]
    threat_type: str | None
    malware: str | None
    confidence_level: int | None
    first_seen: datetime | None
    last_seen: datetime | None
    tags: list[str]


class ThreatFoxData(BaseModel):
    model_config = ConfigDict(extra="allow")
    provider_status: str | None = None
    target: str
    kind: Literal["domain", "ip"]
    status: APIStatus
    returned_count: int
    skipped_count: int
    truncated: bool
    iocs: list[ThreatFoxIOC]
    error: str | None


class ProviderData(BaseModel):
    """Providers omit evidence fields on terminal failures.

    Preserve existing supplemental fields without inventing defaults on the wire.
    """

    model_config = ConfigDict(extra="allow")
    error: StrictStr | None = None
    cached: StrictBool | None = None


class ReputationData(ProviderData):
    status: APIStatus
    checked_at: AwareDatetime | None = None
    source: StrictStr | None = None


class VirusTotalData(ReputationData):
    target: StrictStr | None = None
    stats: dict[StrictStr, int] | None = None
    total_engines: int | None = None
    engines: list[dict[str, Any]] | None = None


class AbuseIPDBData(ReputationData):
    ip: StrictStr | None = None
    abuse_confidence_score: int | None = None
    total_reports: int | None = None
    distinct_reporters: int | None = None
    reports: list[dict[str, Any]] | None = None


class URLhausData(ReputationData):
    target: StrictStr | None = None
    url_count: int | None = None
    returned_count: int | None = None
    urls: list[dict[str, Any]] | None = None


class URLScanData(ReputationData):
    target: StrictStr | None = None
    total_scans: int | None = None
    returned_count: int | None = None
    scans: list[dict[str, Any]] | None = None
    latest_scan: dict[str, Any] | None = None


class BGPData(ProviderData):
    ip: StrictStr | None = None
    status: Literal["observed", "not_observed", "unavailable"]
    prefix: StrictStr | None = None
    prefix_length: int | None = None
    address_count: StrictStr | None = None
    origin_asns: list[StrictStr] | None = None


class HostingData(ProviderData):
    ip: StrictStr | None = None
    provider: StrictStr | None = None
    asn: StrictStr | None = None


class PrivacyData(ProviderData):
    ip: StrictStr | None = None
    is_anonymous: StrictBool | None = None
    vpn: StrictBool | None = None
    proxy: StrictBool | None = None
    tor: StrictBool | None = None
    hosting: StrictBool | None = None
    residential_proxy: StrictBool | None = None
    service: StrictStr | None = None
