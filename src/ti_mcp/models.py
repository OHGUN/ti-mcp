from datetime import datetime
from typing import Literal

from pydantic import BaseModel, Field

Kind = Literal["ipv4", "ipv6", "domain", "url", "hash", "invalid"]
Status = Literal["found", "not_found", "unavailable"]
Source = Literal["crt.sh", "internetdb", "abuseipdb", "otx", "urlscan", "virustotal"]
Signal = Literal["malicious", "suspicious", "benign", "unknown"]


class Evidence(BaseModel):
    untrusted: Literal[True] = True
    source: Source
    value: str


class SourceResult(BaseModel):
    source: Source
    status: Status
    reason: str
    evidence: list[Evidence] = Field(default_factory=list)
    signal: Signal = "unknown"
    metrics: dict[str, int] = Field(default_factory=dict)
    retry_after: Evidence | None = None
    cached: bool = False
    fetched_at: datetime | None = None


class Coverage(BaseModel):
    answered: int
    asked: int


class Reason(BaseModel):
    source: Source
    code: str
    signal: Signal


class Assessment(BaseModel):
    verdict: Literal[
        "malicious", "suspicious", "benign", "unknown", "insufficient_data"
    ]
    confidence: Literal["none", "low", "medium", "high"]
    coverage: Coverage
    reasons: list[Reason]


class LookupResult(BaseModel):
    kind: Kind
    verdict: Literal["observed", "no_record", "unknown"]
    reason: str
    sources: list[SourceResult] = Field(default_factory=list)
    assessment: Assessment
