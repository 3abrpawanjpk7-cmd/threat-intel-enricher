import asyncio

from src.models import IoCType
from src.providers.abuseipdb import AbuseIPDBProvider


def test_abuseipdb_skips_non_ipv4(monkeypatch) -> None:
    monkeypatch.setenv("ABUSEIPDB_API_KEY", "test-key")
    provider = AbuseIPDBProvider()

    async def run() -> None:
        result = await provider.lookup("evil.example.com", IoCType.DOMAIN)
        assert result.provider == "abuseipdb"
        assert result.status == "skipped"
        assert result.score == 0

    asyncio.run(run())


def test_abuseipdb_disabled_without_api_key(monkeypatch) -> None:
    monkeypatch.delenv("ABUSEIPDB_API_KEY", raising=False)
    provider = AbuseIPDBProvider(api_key="")

    async def run() -> None:
        result = await provider.lookup("185.220.101.4", IoCType.IPV4)
        assert result.provider == "abuseipdb"
        assert result.status == "disabled"
        assert result.score == 0

    asyncio.run(run())
