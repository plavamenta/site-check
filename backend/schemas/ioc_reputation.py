"""Contracts for opt-in reputation lookups of extracted indicators."""

from datetime import datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, StrictBool, field_validator

Provider = Literal["VirusTotal", "ThreatFox", "URLhaus", "AbuseIPDB"]
IndicatorType = Literal[
    "domain", "ipv4", "ipv6", "url", "websocket", "md5", "sha1", "sha256"
]


class IOCReputationCandidate(BaseModel):
    indicator_id: str
    type: IndicatorType
    value: str
    providers: list[Provider]
    origin: Literal["extracted", "collected_script", "both"]
    hash_bases: list[Literal["response_bytes", "inline_utf8"]] = Field(
        default_factory=list
    )
    reason: str | None = None


class IOCReputationSnapshot(BaseModel):
    snapshot_id: str | None
    candidates: list[IOCReputationCandidate]
    expires_in_seconds: int


class IOCReputationRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    snapshot_id: str = Field(pattern=r"^[a-f0-9]{32}$")
    indicator_id: str = Field(pattern=r"^[a-f0-9]{64}$")
    provider: Provider
    consent: StrictBool
    refresh: StrictBool = False

    @field_validator("consent")
    @classmethod
    def require_consent(cls, value):
        if not value:
            raise ValueError("Explicit lookup consent is required")
        return value


class IOCReputationData(BaseModel):
    snapshot_id: str
    indicator_id: str
    type: IndicatorType
    value: str
    provider: Provider
    lookup_kind: Literal["domain", "ip", "url", "hash"]
    metrics: dict[str, int]
    event_at: datetime | None = None
    event_label: str | None = None
