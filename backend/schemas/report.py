"""Shared validation for analysis-specific public report data."""

from pydantic import BaseModel, ConfigDict


class AnalysisData(BaseModel):
    """Validate known fields without dropping supplemental evidence.

    Optional fields are omitted by route serialization when the service did
    not return them. Known fields are strict to avoid coercing bad findings.
    """

    model_config = ConfigDict(strict=True, extra="allow")


class TimedAnalysisData(AnalysisData):
    checked_at: str
    cached: bool | None = None


class ProviderHealthRow(AnalysisData):
    name: str
    configured: bool


class ProviderHealthData(AnalysisData):
    providers: list[ProviderHealthRow]
