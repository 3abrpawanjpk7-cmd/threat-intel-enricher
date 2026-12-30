from __future__ import annotations

import time
from typing import Optional

from src.models import EnrichedReport


class TTLCache:
    def __init__(self, ttl_seconds: int = 300) -> None:
        self._ttl = ttl_seconds
        self._store: dict[str, tuple[float, EnrichedReport]] = {}

    def get(self, key: str) -> Optional[EnrichedReport]:
        item = self._store.get(key)
        if not item:
            return None
        expires_at, report = item
        if time.time() > expires_at:
            self._store.pop(key, None)
            return None
        return report.model_copy(update={"cached": True})

    def set(self, key: str, report: EnrichedReport) -> None:
        self._store[key] = (time.time() + self._ttl, report)
