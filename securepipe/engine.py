"""Audit orchestration: run enabled scanners, apply policy, score, gate and compare."""

from __future__ import annotations

import time
import uuid
from datetime import UTC, date, datetime
from pathlib import Path

import httpx

from securepipe import regression, sbom, scoring
from securepipe.models import Finding, GateSummary, Report, ScannerRun
from securepipe.policy import Policy
from securepipe.scanners import dependencies, dockerfile, infrastructure, secrets, workflows
from securepipe.scanners.base import Context, run_scanner, walk
from securepipe.scanners.manifests import Component


def run_audit(
    root: Path,
    policy: Policy | None = None,
    baseline: Report | None = None,
    osv_client: httpx.Client | None = None,
    today: date | None = None,
    target_name: str | None = None,
) -> Report:
    started = time.perf_counter()
    root = Path(root).resolve()
    if not root.is_dir():
        raise NotADirectoryError(f"not a directory: {root}")
    policy = policy or Policy()
    ctx = Context(root=root, policy=policy, files=walk(root, policy.ignore_paths))
    notes: list[str] = []
    runs: list[ScannerRun] = []
    by_run: dict[str, list[Finding]] = {}
    components: list[Component] = []
    if policy.enabled("dependencies"):
        components = dependencies.collect_components(ctx)

    table = {
        "dependencies": (
            lambda: dependencies.scan(
                ctx, components=components, osv_client=osv_client, notes=notes.append
            ),
            lambda: dependencies.count(ctx),
        ),
        "secrets": (lambda: secrets.scan(ctx, notes), lambda: secrets.count(ctx)),
        "dockerfile": (lambda: dockerfile.scan(ctx), lambda: dockerfile.count(ctx)),
        "workflows": (lambda: workflows.scan(ctx), lambda: workflows.count(ctx)),
        "infrastructure": (lambda: infrastructure.scan(ctx), lambda: infrastructure.count(ctx)),
    }
    for name, (fn, examined) in table.items():
        if policy.enabled(name):
            run, found = run_scanner(name, fn, examined)
            runs.append(run)
            by_run[name] = found

    findings: list[Finding] = [f for found in by_run.values() for f in found]
    notes += policy.apply(findings, today or date.today())
    kept = {id(f) for f in findings}
    for run in runs:
        run.findings = sum(1 for f in by_run[run.name] if id(f) in kept)
        if run.error:
            notes.append(f"scanner '{run.name}' failed: {run.error}")
    findings.sort(key=lambda f: (-f.severity.rank, f.scanner, f.file, f.line or 0, f.rule_id))

    value = scoring.score(findings)
    report = Report(
        id=uuid.uuid4().hex[:12],
        target=target_name or root.name,
        created_at=datetime.now(UTC).isoformat(timespec="seconds"),
        score=value,
        grade=scoring.grade(value),
        counts=scoring.counts(findings),
        scanners=runs,
        findings=findings,
        recommendations=scoring.recommendations(findings),
        components=[c.__dict__ for c in components],
        notes=notes,
    )
    if baseline is not None:
        report.regression = regression.compare(report, baseline)
    new = regression.regressions(report.regression) if report.regression else 0
    result = policy.evaluate(findings, value, new)
    report.gate = GateSummary(
        passed=result.passed, reasons=result.reasons, threshold=result.threshold
    )
    report.duration_s = round(time.perf_counter() - started, 3)
    return report


def sbom_for(report: Report) -> dict:
    comps = [Component(**c) for c in report.components]
    return sbom.build(comps, report.target, serial=str(uuid.uuid5(uuid.NAMESPACE_URL, report.id)))
