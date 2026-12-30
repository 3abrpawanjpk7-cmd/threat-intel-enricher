from __future__ import annotations

from datetime import datetime, timezone
from enum import Enum
from typing import Any

from pydantic import BaseModel, Field


class IoCType(str, Enum):
    IPV4 = "ipv4"
    IPV6 = "ipv6"
    DOMAIN = "domain"
    MD5 = "md5"
    SHA1 = "sha1"
    SHA256 = "sha256"
    UNKNOWN = "unknown"


class Verdict(str, Enum):
    BENIGN = "BENIGN"
    SUSPICIOUS = "SUSPICIOUS"
    MALICIOUS = "MALICIOUS"
    INTERNAL_SKIPPED = "INTERNAL_SKIPPED"


class EventInput(BaseModel):
    event_id: str
    indicator: str
    source_module: str = "gateway"


class ProviderResult(BaseModel):
    provider: str
    status: str # "ok", "miss", "error", "skipped"
    score: int = Field(default=0, ge=0, le=100)
    asn: str | None = None
    isp: str | None = None
    country: str | None = None
    tags: list[str] = Field(default_factory=list)
    reports_count: int = 0
    detail: str | None = None
    raw: dict[str, Any] = Field(default_factory=dict)


class EnrichedContext(BaseModel):
    asn: str | None = None
    isp: str | None = None
    country: str | None = None
    tags: list[str] = Field(default_factory=list)
    reports_count: int = 0


class EnrichedReport(BaseModel):
    event_id: str
    raw_indicator: str
    normalized_ioc: str
    ioc_type: IoCType
    cached: bool = False
    partial_enrichment: bool = False
    risk_score: int = Field(default=0, ge=0, le=100)
    verdict: Verdict = Verdict.BENIGN
    context: EnrichedContext = Field(default_factory=EnrichedContext)
    sources: dict[str, ProviderResult] = Field(default_factory=dict)
    enriched_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
