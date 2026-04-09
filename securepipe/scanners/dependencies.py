"""Dependency vulnerability scanning against local (and optionally OSV) advisories."""

from __future__ import annotations

import json
from collections.abc import Callable, Iterator
from dataclasses import dataclass, field
from importlib import resources
from pathlib import Path
from typing import Any

import httpx

from securepipe.models import Finding, Severity, severity_from_cvss
from securepipe.scanners.base import Context, read_text
from securepipe.scanners.manifests import Component, is_manifest, parse_manifest
from securepipe.versions import in_range, normalize_name

SCANNER = "dependencies"
OSV_URL = "https://api.osv.dev/v1/query"


@dataclass
class Advisory:
    id: str
    ecosystem: str
    package: str
    summary: str
    cvss: float | None = None
    severity: str | None = None
    cwe: str | None = None
    ranges: list[dict[str, str | None]] = field(default_factory=list)
    references: list[str] = field(default_factory=list)


def _to_advisory(d: dict[str, Any]) -> Advisory:
    return Advisory(
        id=str(d["id"]),
        ecosystem=str(d["ecosystem"]),
        package=str(d["package"]),
        summary=str(d.get("summary", "")),
        cvss=d.get("cvss"),
        severity=d.get("severity"),
        cwe=d.get("cwe"),
        ranges=list(d.get("ranges") or []),
        references=list(d.get("references") or []),
    )


def load_advisories(extra_files: list[Path] | None = None) -> list[Advisory]:
    raw = json.loads(
        resources.files("securepipe.data").joinpath("advisories.json").read_text("utf-8")
    )
    items = list(raw.get("advisories", []))
    for p in extra_files or []:
        data = json.loads(Path(p).read_text("utf-8"))
        items += data.get("advisories", [])
    return [_to_advisory(i) for i in items]


def index(advs: list[Advisory]) -> dict[tuple[str, str], list[Advisory]]:
    idx: dict[tuple[str, str], list[Advisory]] = {}
    for a in advs:
        idx.setdefault((a.ecosystem, normalize_name(a.ecosystem, a.package)), []).append(a)
    return idx


def matches(adv: Advisory, comp: Component) -> bool:
    if comp.version is None:
        return False
    for r in adv.ranges:
        res = in_range(
            comp.ecosystem, comp.version, str(r.get("introduced") or "0"), r.get("fixed")
        )
        if res:
            return True
    return False


def _severity(adv: Advisory) -> Severity:
    if adv.cvss is not None:
        return severity_from_cvss(float(adv.cvss))
    if adv.severity:
        try:
            return Severity.parse(adv.severity)
        except ValueError:
            pass
    return Severity.MEDIUM


def finding_for(adv: Advisory, comp: Component) -> Finding:
    fixed = next((str(r["fixed"]) for r in adv.ranges if r.get("fixed")), None)
    return Finding(
        scanner=SCANNER,
        rule_id=adv.id,
        title=f"{comp.name} {comp.version}: {adv.summary}"[:200],
        severity=_severity(adv),
        file=comp.source,
        cvss=adv.cvss,
        cwe=adv.cwe,
        description=f"{comp.ecosystem} '{comp.name}' {comp.version} is affected by {adv.id}.",
        remediation=(
            f"Upgrade {comp.name} to {fixed} or later."
            if fixed
            else f"No fixed version is listed; replace or mitigate {comp.name}."
        ),
        references=adv.references,
        key=f"{comp.ecosystem}:{normalize_name(comp.ecosystem, comp.name)}:{adv.id}",
        metadata={
            "package": comp.name,
            "version": comp.version,
            "fixed": fixed,
            "ecosystem": comp.ecosystem,
            "dev": comp.dev,
        },
    )


def collect_components(ctx: Context) -> list[Component]:
    seen: dict[tuple[str, str, str | None, str], Component] = {}
    for p in ctx.files:
        if not is_manifest(p.name):
            continue
        text = read_text(p)
        if text is None:
            continue
        for c in parse_manifest(p.name, text, ctx.rel(p)):
            seen.setdefault(
                (c.ecosystem, normalize_name(c.ecosystem, c.name), c.version, c.source), c
            )
    return list(seen.values())


def osv_query(comp: Component, client: httpx.Client) -> list[Advisory]:
    """Query OSV for one component. Network errors propagate to the caller."""
    body = {"package": {"name": comp.name, "ecosystem": comp.ecosystem}, "version": comp.version}
    resp = client.post(OSV_URL, json=body, timeout=10)
    resp.raise_for_status()
    out: list[Advisory] = []
    for v in resp.json().get("vulns", []):
        score = None
        for s in v.get("severity", []) or []:
            try:
                score = float(s.get("score"))
            except (TypeError, ValueError):
                pass
        sev = (v.get("database_specific") or {}).get("severity")
        out.append(
            Advisory(
                id=v["id"],
                ecosystem=comp.ecosystem,
                package=comp.name,
                summary=v.get("summary", v["id"]),
                cvss=score,
                severity=str(sev).lower() if sev else None,
                ranges=[{"introduced": "0", "fixed": None}],  # OSV already matched the version
                references=[r.get("url", "") for r in v.get("references", [])][:5],
            )
        )
    return out


def scan(
    ctx: Context,
    advisories: list[Advisory] | None = None,
    osv_client: httpx.Client | None = None,
    components: list[Component] | None = None,
    notes: Callable[[str], None] | None = None,
) -> Iterator[Finding]:
    opts = ctx.policy.dependencies
    advs = (
        advisories
        if advisories is not None
        else load_advisories([Path(f) for f in opts.advisory_files])
    )
    idx = index(advs)
    ignored = set(opts.ignore_vulns)
    for comp in components if components is not None else collect_components(ctx):
        if comp.dev and not opts.include_dev:
            continue
        found = [
            a
            for a in idx.get((comp.ecosystem, normalize_name(comp.ecosystem, comp.name)), [])
            if matches(a, comp)
        ]
        if opts.osv_online and osv_client is not None and comp.version:
            try:
                have = {a.id for a in found}
                found += [a for a in osv_query(comp, osv_client) if a.id not in have]
            except (httpx.HTTPError, ValueError) as exc:
                if notes:
                    notes(f"OSV lookup failed for {comp.name}: {type(exc).__name__}")
        for a in found:
            if a.id not in ignored:
                yield finding_for(a, comp)


def count(ctx: Context) -> int:
    return sum(1 for p in ctx.files if is_manifest(p.name))
