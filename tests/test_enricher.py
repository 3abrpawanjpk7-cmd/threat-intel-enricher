import asyncio

from src.enricher import ThreatIntelEnricher
from src.models import EventInput, Verdict
from src.providers.local_feed import LocalFeedProvider


def test_enrich_and_cache_hit() -> None:
    async def run() -> None:
        enricher = ThreatIntelEnricher([LocalFeedProvider()])
        first = await enricher.enrich(EventInput(event_id="e1", indicator="185[.]220[.]101[.]4"))
        second = await enricher.enrich(EventInput(event_id="e2", indicator="185.220.101.4"))
        internal = await enricher.enrich(EventInput(event_id="e3", indicator="192.168.1.10"))

        assert first.verdict == Verdict.MALICIOUS
        assert first.risk_score == 92
        assert first.cached is False
        assert second.cached is True
        assert internal.verdict == Verdict.INTERNAL_SKIPPED

    asyncio.run(run())