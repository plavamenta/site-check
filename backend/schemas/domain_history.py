from datetime import datetime

from pydantic import BaseModel


class CertificateObservation(BaseModel):
    id: str
    common_name: str | None
    issuer: str | None
    serial_number: str | None
    names: list[str]
    logged_at: datetime | None
    not_before: datetime | None
    not_after: datetime | None


class CertificateHistoryData(BaseModel):
    domain: str
    certificates: list[CertificateObservation]
    total_observed: int
    unique_names: int
    unique_issuers: int
    truncated: bool
    queries_completed: int
    queries_expected: int


class DNSResolutionObservation(BaseModel):
    ip: str
    version: int
    observed_at: datetime
    resolver: str | None


class DNSHistoryData(BaseModel):
    domain: str
    resolutions: list[DNSResolutionObservation]
    unique_ips: int
    total_returned: int
    provider_total: int | None
    potentially_truncated: bool
    malformed_count: int
