"""DNS security report data."""

from schemas.report import AnalysisData


class DNSRecordCheck(AnalysisData):
    status: str
    records: list[str]
    error: str | None


class DNSSECCheck(AnalysisData):
    status: str
    authenticated: bool | None
    ds_records: list[str]
    error: str | None


class SPFCheck(DNSRecordCheck):
    policy: str | None


class DMARCCheck(SPFCheck):
    subdomain_policy: str | None


class CAACheck(DNSRecordCheck):
    record_domain: str | None


class DKIMCheck(DNSRecordCheck):
    selector: str | None


class DNSSecurityData(AnalysisData):
    domain: str
    registered_domain: str
    source: str
    dnssec: DNSSECCheck
    spf: SPFCheck
    dmarc: DMARCCheck
    caa: CAACheck
    dkim: DKIMCheck
    mx: DNSRecordCheck
