from __future__ import annotations

import asyncio

from src.cache import TTLCache
from src.extractors import classify_ioc, defang_and_normalize, is_private_or_reserved_ip
from src.models import EnrichedReport, EventInput, IoCType, ProviderResult, Verdict
from src.providers.base import ThreatProvider
from src.scoring import compute_score_and_context


class ThreatIntelEnricher:
    def __init__(
        self,
        providers: list[ThreatProvider],
        cache: TTLCache | None = None,
        timeout_seconds: float = 3.0,
    ) -> None:
        self._providers = providers
        self._cache = cache or TTLCache()
        self._timeout = timeout_seconds

    async def _query_provider(self, provider: ThreatProvider, ioc: str, ioc_type: IoCType) -> ProviderResult:
        try:
            return await asyncio.wait_for(provider.lookup(ioc, ioc_type), timeout=self._timeout)
        except Exception as exc:
            return ProviderResult(provider=provider.name, status="error", score=0, detail=str(exc))

    async def enrich(self, event: EventInput) -> EnrichedReport:
        normalized = defang_and_normalize(event.indicator)
        ioc_type = classify_ioc(normalized)

        if is_private_or_reserved_ip(normalized):
            return EnrichedReport(
                event_id=event.event_id,
                raw_indicator=event.indicator,
                normalized_ioc=normalized,
                ioc_type=ioc_type,
                verdict=Verdict.INTERNAL_SKIPPED,
            )

        cached = self._cache.get(normalized)
        if cached:
            return cached.model_copy(update={"event_id": event.event_id, "raw_indicator": event.indicator})

        results = await asyncio.gather(
            *(self._query_provider(p, normalized, ioc_type) for p in self._providers)
        )
        risk_score, verdict, context, partial = compute_score_and_context(list(results))

        report = EnrichedReport(
            event_id=event.event_id,
            raw_indicator=event.indicator,
            normalized_ioc=normalized,
            ioc_type=ioc_type,
            partial_enrichment=partial,
            risk_score=risk_score,
            verdict=verdict,
            context=context,
            sources={r.provider: r for r in results},
        )
        self._cache.set(normalized, report)
        return report