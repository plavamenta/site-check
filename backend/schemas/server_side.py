"""Header, redirect, CORS, public document and TLS report data."""

from typing import Literal

from schemas.report import AnalysisData, TimedAnalysisData

ReportStatus = Literal["ok", "partial"]
ProbeStatus = Literal["ok", "incomplete"]


class CORSRedirect(AnalysisData):
    url: str
    http_status: int
    redirect_to: str | None


class CORSProbe(AnalysisData):
    origin: str
    http_status: int | None
    status: ProbeStatus
    origin_policy: str | None
    credentials_advertised: bool | None
    vary_origin: bool | None
    allow_origin: list[str]
    allow_credentials: list[str]
    error: str | None
    final_url: str | None
    last_url: str | None
    redirect_count: int
    redirects_observed: int
    redirect_chain: list[CORSRedirect]
    https_downgrade: bool


class CORSFinding(AnalysisData):
    code: str
    severity: str
    title: str
    detail: str


class CORSData(TimedAnalysisData):
    target: str
    status: ReportStatus
    probes: list[CORSProbe]
    findings: list[CORSFinding]
    expected_probes: int
    max_redirects: int
    same_final_url: bool | None
    cache_ttl: int


class PreflightProbe(AnalysisData):
    kind: Literal["options", "preflight"]
    http_status: int | None
    status: ProbeStatus
    decision: str
    error: str | None
    credentials_sample_allowed: bool | None
    headers: dict[str, list[str]]


class CORSPreflightData(TimedAnalysisData):
    target: str
    status: ReportStatus
    origin: str
    requested_method: str
    requested_header: str
    probes: list[PreflightProbe]
    cache_ttl: int


class HSTSPreloadData(TimedAnalysisData):
    domain: str
    source: str
    status: Literal[
        "preloaded", "pending", "unknown", "removed", "pending-removal", "unavailable"
    ]
    preloaded_domain: str | None
    error: str | None


class TLSVersion(AnalysisData):
    version: str
    status: Literal["supported", "rejected", "inconclusive"]
    cipher: str | None
    bits: int | None
    offered_cipher: str | None = None
    negotiated_version: str | None = None
    reason: str | None = None


class TLSCapabilitiesData(TimedAnalysisData):
    domain: str
    connected_ip: str | None
    port: int
    status: Literal["ok", "partial", "unavailable"]
    versions: list[TLSVersion]
    cipher_samples: list[TLSVersion]
    error: str | None = None


class DocumentHop(AnalysisData):
    url: str | None
    http_status: int


class SecurityTextData(AnalysisData):
    contacts: list[str]
    expires: list[str]
    expiry_status: str
    policy: list[str]
    canonical: list[str]
    preferred_languages: list[str]


class RobotsTextData(AnalysisData):
    counts: dict[str, int]
    samples: dict[str, list[str]]


class SitemapData(AnalysisData):
    kind: Literal["urlset", "sitemapindex"]
    entry_count: int
    location_count: int
    locations: list[str]


class PublicDocument(AnalysisData):
    document: Literal["security.txt", "robots.txt", "sitemap.xml"]
    path: str
    status: Literal["present", "missing", "unrecognized", "unavailable"]
    chain: list[DocumentHop]
    content_type: str | None = None
    details: SecurityTextData | RobotsTextData | SitemapData | None = None
    reason: str | None = None


class PublicDocumentsData(TimedAnalysisData):
    domain: str
    status: ReportStatus
    documents: list[PublicDocument]


class RedirectHop(AnalysisData):
    url: str
    status: int
    protocol: Literal["HTTP", "HTTPS"]
    port: int
    connected_ip: str
    redirect_to: str | None


class RedirectFinding(AnalysisData):
    type: str
    severity: str
    destination: str | None = None
    ip: str | None = None
    message: str | None = None


class RedirectChain(AnalysisData):
    chain: list[RedirectHop]
    redirect_count: int
    redirects_observed: int
    max_redirects: int
    final_url: str | None
    last_url: str | None
    final_status: int | None
    completed: bool
    downgrade: bool
    hostname_change: bool
    www_hostname_change: bool
    other_hostname_change: bool
    https_upgrade: bool
    redirect_loop: bool
    blocked: bool
    blocked_ip: str | None
    blocked_destination: str | None
    findings: list[RedirectFinding]
    error: str | None


class RedirectSecurity(AnalysisData):
    http_available: bool
    https_available: bool
    http_to_https: bool | None
    https_downgrade: bool
    hostname_change: bool
    www_hostname_change: bool
    other_hostname_change: bool
    https_upgrade: bool
    redirect_loop: bool
    blocked_destination: bool
    redirect_count: int
    http: RedirectChain
    https: RedirectChain


class BlockedHeader(AnalysisData):
    name: str
    value: str | None
    redacted: bool
    truncated: bool


class BlockedResponse(AnalysisData):
    http_status: Literal[403]
    url: str
    total_fields: int
    fields: list[BlockedHeader]
    truncated: bool


class HeaderFinding(CORSFinding):
    recommendation: str


class CSPDirective(AnalysisData):
    directive: str
    effective_directive: str | None
    state: str
    sources: list[str]
    sources_truncated: bool
    detail: str


class CSPPolicy(AnalysisData):
    directives: list[CSPDirective]


class CSPPolicyGroup(AnalysisData):
    mode: str
    header_present: bool
    policy_count: int
    truncated: bool
    policies: list[CSPPolicy]
    duplicate_directives: bool


class SecurityHeader(AnalysisData):
    name: str
    value: str | None
    status: str
    description: str
    assessment: str | None
    findings: list[HeaderFinding]
    policies: list[CSPPolicyGroup] | None = None


class HeaderSummary(AnalysisData):
    covered: int
    missing: int
    present: int
    review: int
    not_applicable: int | None = None


class CookieFinding(AnalysisData):
    severity: str
    message: str
    recommendation: str | None = None


class CookieValueData(AnalysisData):
    length: int
    format: str
    empty: bool


class CookieData(AnalysisData):
    name: str
    prefix: str | None
    prefix_requirements_missing: list[str]
    prefix_status: str
    partitioned: bool
    duplicate_attributes: list[str]
    domain_matches_host: bool | None
    path_source: str
    invalid_path: bool
    invalid_expires: bool
    invalid_max_age: bool
    expiry_source: str
    https_response: bool | None
    purpose: str
    value_analysis: CookieValueData
    secure: bool
    http_only: bool
    same_site: str
    domain: str
    host_only: bool
    path: str
    path_explicit_root: bool
    expires: str | None
    max_age: int | None
    type: str
    expired: bool
    status: str
    findings: list[CookieFinding]
    recommendations: list[CookieFinding]


class CookieSummary(AnalysisData):
    total: int
    secure: int
    http_only: int
    review: int


class CookieSecurity(AnalysisData):
    cookies: list[CookieData]
    unparsed_count: int
    summary: CookieSummary


class BannerHeader(AnalysisData):
    header: str
    value: str
    version_disclosed: bool


class Technology(AnalysisData):
    product: str
    version: str | None
    header: str
    evidence: str


class InformationDisclosure(AnalysisData):
    headers: list[BannerHeader]
    technologies: list[Technology]


class HTTPProtocols(AnalysisData):
    status: str
    http2: str
    http3: str
    draft_http3: list[str]
    protocols: list[str]
    raw: list[str]


class HSTSObservation(AnalysisData):
    status: str
    max_age: int | None
    include_subdomains: bool
    preload_directive: bool
    header_requirements_met: bool | None
    raw: list[str]


class ResponseInsights(AnalysisData):
    information_disclosure: InformationDisclosure
    http_protocols: HTTPProtocols
    hsts: HSTSObservation


class CacheDirective(AnalysisData):
    name: str
    value: int | str | None


class CacheControl(AnalysisData):
    status: str
    values: list[str]
    directives: list[CacheDirective]
    notes: list[str]
    issues: list[str]
    set_cookie_observed: bool
    vary: list[str]
    age: list[str]
    expires: list[str]


class CrossOriginPolicy(AnalysisData):
    header: str
    mode: str
    values: list[str]
    policy: str | None
    status: str
    detail: str


class ResponsePolicies(AnalysisData):
    cache_control: CacheControl
    cross_origin: list[CrossOriginPolicy]
    isolation_candidate: bool


class SecurityHeadersData(TimedAnalysisData):
    domain: str
    url: str
    requested_url: str
    requested_scheme: Literal["http", "https"]
    requested_path: str
    response_scheme: Literal["http", "https"] | None
    source: str
    status: ReportStatus
    http_status: int | None
    connected_ip: str | None
    is_redirect: bool
    https_redirects: RedirectSecurity
    access_status: str
    response_insights: ResponseInsights | None
    security_headers: list[SecurityHeader] | None
    blocked_response_headers: BlockedResponse | None
    response_policies: ResponsePolicies | None
    summary: HeaderSummary | None
    cookie_security: CookieSecurity | None
    analysis_warning: str | None
    cache_ttl: int
