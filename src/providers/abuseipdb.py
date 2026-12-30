from __future__ import annotations

import os
import httpx

from src.models import IoCType, ProviderResult
from src.providers.base import ThreatProvider


class AbuseIPDBProvider(ThreatProvider):
    """Optional external IPv4 provider backed by AbuseIPDB (requires API key)."""

    name = "abuseipdb"
    endpoint = "https://api.abuseipdb.com/api/v2/check"

    def __init__(self, api_key: str | None = None, timeout: float = 5.0) -> None:
        self.api_key = api_key or os.getenv("ABUSEIPDB_API_KEY", "")
        self.timeout = timeout

    async def lookup(self, normalized_ioc: str, ioc_type: IoCType) -> ProviderResult:
        if ioc_type != IoCType.IPV4:
            return ProviderResult(provider=self.name, status="skipped", score=0)
        if not self.api_key:
            return ProviderResult(provider=self.name, status="disabled", score=0)

        headers = {"Key": self.api_key, "Accept": "application/json"}
        params = {"ipAddress": normalized_ioc, "maxAgeInDays": "90"}

        try:
            async with httpx.AsyncClient(timeout=self.timeout) as client:
                resp = await client.get(self.endpoint, headers=headers, params=params)
                resp.raise_for_status()
                payload = resp.json().get("data", {})
        except Exception as exc:
            return ProviderResult(
                provider=self.name,
                status="error",
                score=0,
                raw={"error": str(exc)},
            )

        score = int(payload.get("abuseConfidenceScore", 0))
        return ProviderResult(
            provider=self.name,
            status="ok",
            score=score,
            isp=payload.get("isp"),
            country=payload.get("countryCode"),
            reports_count=int(payload.get("totalReports", 0)),
            raw=payload,
        )

