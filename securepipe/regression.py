"""Security regression detection: compare a report against a baseline by fingerprint."""

from __future__ import annotations

from securepipe.models import Finding, RegressionSummary, Report
from securepipe.scoring import active


def compare(current: Report, baseline: Report) -> RegressionSummary:
    cur: dict[str, Finding] = {f.fingerprint: f for f in active(current.findings)}
    old: dict[str, Finding] = {f.fingerprint: f for f in active(baseline.findings)}
    new = sorted(set(cur) - set(old))
    fixed = sorted(set(old) - set(cur))
    worsened = sorted(
        fp for fp in set(cur) & set(old) if cur[fp].severity.rank > old[fp].severity.rank
    )
    return RegressionSummary(
        baseline_id=baseline.id,
        new=new,
        fixed=fixed,
        worsened=worsened,
        unchanged=len(set(cur) & set(old)) - len(worsened),
        score_delta=round(current.score - baseline.score, 1),
    )


def regressions(summary: RegressionSummary) -> int:
    """Number of findings that make the codebase worse than the baseline."""
    return len(summary.new) + len(summary.worsened)
