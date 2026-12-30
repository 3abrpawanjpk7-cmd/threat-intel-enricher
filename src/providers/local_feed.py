from __future__ import annotations

import json
from pathlib import Path

from src.models import IoCType, ProviderResult
from src.providers.base import ThreatProvider


class LocalFeedProvider(ThreatProvider):
    name = "local_feed"

    def __init__(self, feed_path: str = "sample_data/mock_ioc_feed.json") -> None:
        path = Path(feed_path)
        self._data: dict[str, dict] = json.loads(path.read_text(encoding="utf-8"))  if path.exists() else {}

    async def lookup(self, normalized_ioc: str, ioc_type: IoCType) -> ProviderResult:
        entry = self._data.get(normalized_ioc)
        if not entry:
            return ProviderResult(provider=self.name, status="miss", score=0)

        return ProviderResult(
            provider=self.name,
            status="ok",
            score=int(entry.get("score", 0)),
            asn=entry.get("asn"),
            isp=entry.get("isp"),
            country=entry.get("country"),
            tags=list(entry.get("tags", [])),
            reports_count=int(entry.get("reports_count", 0)),
            raw=entry,
        )
