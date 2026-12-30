\# threat-intel-enricher



Async Indicator of Compromise (IoC) enrichment module designed for integration into a Security Event Gateway alongside `auth-audit-module`, `tamper-evident-audit-ledger`, and `realtime-alert-engine`.



\## Features

\- \*\*Normalization \& Defanging:\*\* Handles `hxxp://`, `\[.]`, `(.)`, `\[:]`, paths, and case normalization; classifies IPv4, IPv6, domains, MD5, SHA-1, and SHA-256.

\- \*\*Internal IP Guard:\*\* Skips RFC1918/private, loopback, and link-local addresses before external lookups.

\- \*\*TTL Caching:\*\* Avoids redundant feed queries and API rate limits on repeat indicators.

\- \*\*Concurrent Provider Fan-Out:\*\* Queries providers via `asyncio.gather` with per-provider timeouts and graceful degradation (`partial\_enrichment`).

\- \*\*Weighted Risk Scoring:\*\* Produces a `0–100` score and verdict (`BENIGN`, `SUSPICIOUS`, `MALICIOUS`, `INTERNAL\_SKIPPED`).

\- \*\*Zero-Key Offline Mode:\*\* Ships with `LocalFeedProvider` and `sample\_data/mock\_ioc\_feed.json`.



\## Quick Start

```bash

python -m venv venv

venv\\Scripts\\activate

pip install -r requirements.txt

pytest -v



