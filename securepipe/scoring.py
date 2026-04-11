"""Risk scoring (100 = best) and remediation recommendations."""

from __future__ import annotations

from collections import defaultdict

from securepipe.models import Finding, Recommendation, Severity

WEIGHTS: dict[Severity, float] = {
    Severity.CRITICAL: 25.0,
    Severity.HIGH: 10.0,
    Severity.MEDIUM: 4.0,
    Severity.LOW: 1.0,
    Severity.INFO: 0.0,
}
# Repeated findings of one rule saturate so a single noisy rule cannot zero the score alone.
DIMINISH = 0.6


def active(findings: list[Finding]) -> list[Finding]:
    return [f for f in findings if not f.waived]


def penalty(findings: list[Finding]) -> float:
    by_rule: dict[tuple[str, Severity], int] = defaultdict(int)
    total = 0.0
    for f in sorted(active(findings), key=lambda x: (x.rule_id, x.fingerprint)):
        k = (f.rule_id, f.severity)
        total += WEIGHTS[f.severity] * (DIMINISH ** by_rule[k])
        by_rule[k] += 1
    return total


def score(findings: list[Finding]) -> float:
    return round(max(0.0, 100.0 - penalty(findings)), 1)


def grade(value: float) -> str:
    for threshold, letter in ((90, "A"), (80, "B"), (65, "C"), (50, "D")):
        if value >= threshold:
            return letter
    return "F"


def counts(findings: list[Finding]) -> dict[str, int]:
    out = {s.value: 0 for s in Severity}
    for f in active(findings):
        out[f.severity.value] += 1
    out["waived"] = sum(1 for f in findings if f.waived)
    out["total"] = sum(v for k, v in out.items() if k not in ("waived", "total"))
    return out


def recommendations(findings: list[Finding], limit: int = 10) -> list[Recommendation]:
    """Group active findings by rule and rank groups by the score they would recover."""
    groups: dict[str, list[Finding]] = defaultdict(list)
    for f in active(findings):
        groups[f.rule_id].append(f)
    base = penalty(findings)
    ranked: list[Recommendation] = []
    for rule, items in groups.items():
        rest = [f for f in active(findings) if f.rule_id != rule]
        impact = round(base - penalty(rest), 1)
        top = max(items, key=lambda f: f.severity.rank)
        scope = f"{len(items)} occurrence(s)" if len(items) > 1 else "1 occurrence"
        ranked.append(
            Recommendation(
                priority=0,
                title=top.title if len(items) == 1 else f"{rule}: {top.title.split(':')[0]}",
                detail=f"{top.remediation or 'Review.'} ({scope}, {top.severity.value})",
                rule_ids=[rule],
                count=len(items),
                impact=impact,
            )
        )
    ranked.sort(key=lambda r: (-r.impact, r.rule_ids[0]))
    for i, r in enumerate(ranked[:limit], 1):
        r.priority = i
    return ranked[:limit]
