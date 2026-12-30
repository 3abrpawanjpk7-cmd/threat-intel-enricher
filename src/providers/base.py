from __future__ import annotations

from abc import ABC, abstractmethod

from src.models import IoCType, ProviderResult


class ThreatProvider(ABC):
    name: str

    @abstractmethod
    async def lookup(self, normalized_ioc: str, ioc_type: IoCType) -> ProviderResult:
        """Query the threat intel source and return a normalized ProviderResult."""

