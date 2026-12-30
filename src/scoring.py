from __future__ import annotations

from src.models import EnrichedContext, ProviderResult, Verdict


def compute_score_and_context(results: list[ProviderResult]) -> tuple[int, Verdict, EnrichedContext, bool]:
    ok_results = [r for r in results if r.status == "ok"]
    partial = any(r.status == "error" for r in results)

    if not ok_results:
        return 0, Verdict.BENIGN, EnrichedContext(), partial

    # Weighted average favoring the highest-confidence hit slightly
    scores = [r.score for r in ok_results]
    risk_score = min(100, round((max(scores) * 0.7) + ((sum(scores) / len(scores)) * 0.3)))

    if risk_score >= 70:
        verdict = Verdict.MALICIOUS
    elif risk_score >= 30:
        verdict = Verdict.SUSPICIOUS
    else:
        verdict = Verdict.BENIGN

    tags: set[str] = set()
    asn = isp = country = None
    reports_count = 0

    for r in ok_results:
        tags.update(r.tags)
        asn = asn or r.asn
        isp = isp or r.isp
        country = country or r.country
        reports_count += r.reports_count

    context = EnrichedContext(
        asn=asn,
        isp=isp,
        country=country,
        tags=sorted(tags),
        reports_count=reports_count,
    )
    return risk_score, verdict, context, partial