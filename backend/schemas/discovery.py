"""Response data for bounded DNS and HTML discovery observations."""

from typing import Literal

from schemas.report import AnalysisData, TimedAnalysisData


class CnameHop(AnalysisData):
    hostname: str
    target: str


class StorageReference(AnalysisData):
    provider: str
    bucket: str | None
    region: str | None
    account: str | None = None
    endpoint_type: str
    endpoint: str
    source: str
    access_status: Literal["not_verified"]


class DNSStorageReference(StorageReference):
    hostname: str


class ContentStorageReference(StorageReference):
    evidence: str


class CloudStorageData(AnalysisData):
    domain: str
    hostname: str
    source: str
    resolver: str
    status: Literal["found", "no_reference", "not_found", "incomplete"]
    references: list[DNSStorageReference]
    cname_chain: list[CnameHop]
    error: str | None
    note: str | None


class ContentDiscoveryData(AnalysisData):
    hostname: str
    source: str
    status: Literal["found", "no_reference", "incomplete"]
    references: list[ContentStorageReference]
    http_status: int | None
    redirect_count: int
    truncated: bool
    error: str | None
    note: str | None


class DanglingResolver(AnalysisData):
    resolver: str
    status: Literal["exists", "nxdomain", "incomplete"]
    chain: list[CnameHop]
    terminal: str
    error: str | None


class DanglingDNSData(TimedAnalysisData):
    domain: str
    hostname: str
    source: str
    status: Literal[
        "inconclusive",
        "potential_dangling",
        "hostname_not_found",
        "target_exists",
        "no_cname",
    ]
    severity: Literal["unknown", "review", "info"]
    cname_chain: list[CnameHop]
    terminal: str | None
    resolvers: list[DanglingResolver]
    note: str | None


class AddressSignature(AnalysisData):
    ipv4: list[str]
    ipv6: list[str]


class WildcardSample(AddressSignature):
    hostname: str
    status: Literal["resolved", "no_address", "nxdomain", "incomplete"]
    errors: dict[str, str]


class WildcardResolver(AnalysisData):
    resolver: str
    samples: list[WildcardSample]


class WildcardDNSData(TimedAnalysisData):
    scope: str
    status: Literal["observed", "not_observed", "inconclusive"]
    signature: AddressSignature | None
    resolvers: list[WildcardResolver]
    cache_ttl: int
    note: str | None
