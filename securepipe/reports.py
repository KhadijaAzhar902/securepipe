"""Report exporters: JSON, self-contained HTML and SARIF 2.1.0."""

from __future__ import annotations

import json
from html import escape
from typing import Any

from securepipe import __version__
from securepipe.models import Finding, Report, Severity

SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
SARIF_LEVEL = {
    Severity.CRITICAL: "error",
    Severity.HIGH: "error",
    Severity.MEDIUM: "warning",
    Severity.LOW: "note",
    Severity.INFO: "note",
}
# GitHub code scanning uses security-severity (0-10) to bucket results.
SARIF_SCORE = {
    Severity.CRITICAL: 9.5,
    Severity.HIGH: 8.0,
    Severity.MEDIUM: 5.5,
    Severity.LOW: 3.0,
    Severity.INFO: 0.5,
}


def to_json(report: Report) -> str:
    return report.model_dump_json(indent=2)


def to_sarif_dict(report: Report) -> dict[str, Any]:
    rules: dict[str, dict[str, Any]] = {}
    results: list[dict[str, Any]] = []
    for f in report.findings:
        if f.rule_id not in rules:
            rule: dict[str, Any] = {
                "id": f.rule_id,
                "name": f.rule_id.replace("-", ""),
                "shortDescription": {"text": f.title[:200]},
                "fullDescription": {"text": f.description or f.title},
                "help": {
                    "text": f.remediation or "Review and remediate.",
                    "markdown": f"**Remediation:** {f.remediation or 'Review and remediate.'}",
                },
                "defaultConfiguration": {"level": SARIF_LEVEL[f.severity]},
                "properties": {
                    "security-severity": str(
                        f.cvss if f.cvss is not None else SARIF_SCORE[f.severity]
                    ),
                    "tags": ["security", f.scanner] + ([f.cwe] if f.cwe else []),
                },
            }
            if f.references:
                rule["helpUri"] = f.references[0]
            rules[f.rule_id] = rule
        loc: dict[str, Any] = {"artifactLocation": {"uri": f.file or "."}}
        if f.line:
            loc["region"] = {"startLine": f.line}
        result: dict[str, Any] = {
            "ruleId": f.rule_id,
            "ruleIndex": list(rules).index(f.rule_id),
            "level": SARIF_LEVEL[f.severity],
            "message": {"text": f"{f.title}. {f.description}".strip()},
            "locations": [{"physicalLocation": loc}],
            "partialFingerprints": {"securepipe/v1": f.fingerprint},
            "properties": {"severity": f.severity.value, "scanner": f.scanner},
        }
        if f.waived:
            result["suppressions"] = [
                {"kind": "external", "justification": f.waiver_reason or "waived"}
            ]
        results.append(result)
    return {
        "$schema": SARIF_SCHEMA,
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "SecurePipe",
                        "version": __version__,
                        "informationUri": "https://example.invalid/securepipe",
                        "rules": list(rules.values()),
                    }
                },
                "results": results,
                "invocations": [
                    {
                        "executionSuccessful": not any(r.error for r in report.scanners),
                        "endTimeUtc": report.created_at,
                    }
                ],
            }
        ],
    }


def to_sarif(report: Report) -> str:
    return json.dumps(to_sarif_dict(report), indent=2)


_CSS = """
:root{color-scheme:dark}
body{margin:0;font:14px/1.5 system-ui,-apple-system,Segoe UI,Roboto,sans-serif;background:#0d1117;color:#e6edf3}
main{max-width:1100px;margin:0 auto;padding:32px 20px}
h1{margin:0 0 4px;font-size:24px}h2{margin:32px 0 12px;font-size:17px;border-bottom:1px solid #30363d;padding-bottom:6px}
.muted{color:#8b949e}.cards{display:flex;gap:12px;flex-wrap:wrap;margin:16px 0}
.card{background:#161b22;border:1px solid #30363d;border-radius:8px;padding:12px 16px;min-width:110px}
.card b{display:block;font-size:26px}.pass{color:#3fb950}.fail{color:#f85149}
table{width:100%;border-collapse:collapse;background:#161b22;border:1px solid #30363d;border-radius:8px}
th,td{text-align:left;padding:8px 10px;border-bottom:1px solid #21262d;vertical-align:top}
th{color:#8b949e;font-weight:600;font-size:12px;text-transform:uppercase}
.sev{display:inline-block;padding:1px 8px;border-radius:10px;font-size:12px;font-weight:600;color:#0d1117}
.critical{background:#ff6b6b}.high{background:#ffa657}.medium{background:#e3b341}
.low{background:#58a6ff}.info{background:#8b949e}
code{background:#1f2430;padding:1px 5px;border-radius:4px;font-size:12px}
"""


def _sev(s: Severity) -> str:
    return f'<span class="sev {escape(s.value)}">{escape(s.value)}</span>'


def _row(f: Finding) -> str:
    loc = escape(f.file) + (f":{f.line}" if f.line else "")
    waived = f' <span class="muted">(waived: {escape(f.waiver_reason)})</span>' if f.waived else ""
    return (
        f"<tr><td>{_sev(f.severity)}</td><td><code>{escape(f.rule_id)}</code></td>"
        f"<td>{escape(f.title)}{waived}<div class='muted'>{escape(f.description)}</div></td>"
        f"<td><code>{loc}</code></td><td>{escape(f.remediation)}</td></tr>"
    )


def to_html(report: Report) -> str:
    gate_cls, gate_txt = ("pass", "PASSED") if report.gate.passed else ("fail", "FAILED")
    cards = "".join(
        f'<div class="card"><b>{report.counts.get(s.value, 0)}</b>{_sev(s)}</div>'
        for s in (Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW, Severity.INFO)
    )
    reasons = "".join(f"<li>{escape(r)}</li>" for r in report.gate.reasons)
    recs = "".join(
        f"<tr><td>{r.priority}</td><td>{escape(r.title)}</td><td>{escape(r.detail)}</td>"
        f"<td>+{r.impact}</td></tr>"
        for r in report.recommendations
    )
    runs = "".join(
        f"<tr><td>{escape(r.name)}</td><td>{r.files_examined}</td><td>{r.findings}</td>"
        f"<td>{r.duration_s}s</td><td>{escape(r.error or 'ok')}</td></tr>"
        for r in report.scanners
    )
    notes = "".join(f"<li>{escape(n)}</li>" for n in report.notes)
    reg = ""
    if report.regression:
        g = report.regression
        reg = (
            f"<h2>Regression vs baseline <code>{escape(g.baseline_id or '')}</code></h2>"
            f"<p>{len(g.new)} new, {len(g.fixed)} fixed, {len(g.worsened)} worsened, "
            f"{g.unchanged} unchanged. Score change: {g.score_delta:+}.</p>"
        )
    return f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>SecurePipe report - {escape(report.target)}</title><style>{_CSS}</style></head>
<body><main>
<h1>SecurePipe security report</h1>
<div class="muted">Target <code>{escape(report.target)}</code> &middot; {escape(report.created_at)}
&middot; report <code>{escape(report.id)}</code> &middot; SecurePipe {escape(__version__)}</div>
<div class="cards"><div class="card"><b>{report.score:g}</b>risk score ({escape(report.grade)})</div>
{cards}<div class="card"><b class="{gate_cls}">{gate_txt}</b>gate (fail on {escape(str(report.gate.threshold))})</div></div>
{f"<ul>{reasons}</ul>" if reasons else ""}{reg}
<h2>Top recommendations</h2>
<table><tr><th>#</th><th>Action</th><th>Detail</th><th>Score</th></tr>{recs or "<tr><td colspan=4>None</td></tr>"}</table>
<h2>Findings ({len(report.findings)})</h2>
<table><tr><th>Severity</th><th>Rule</th><th>Finding</th><th>Location</th><th>Remediation</th></tr>
{"".join(_row(f) for f in report.findings) or "<tr><td colspan=5>No findings.</td></tr>"}</table>
<h2>Scanners</h2>
<table><tr><th>Scanner</th><th>Files</th><th>Findings</th><th>Time</th><th>Status</th></tr>{runs}</table>
{f"<h2>Notes</h2><ul>{notes}</ul>" if notes else ""}
</main></body></html>
"""


FORMATS = {
    "json": (to_json, "application/json"),
    "html": (to_html, "text/html; charset=utf-8"),
    "sarif": (to_sarif, "application/sarif+json"),
}


def render(report: Report, fmt: str) -> tuple[str, str]:
    if fmt not in FORMATS:
        raise ValueError(f"unknown format '{fmt}' (choose from {', '.join(FORMATS)})")
    fn, mime = FORMATS[fmt]
    return fn(report), mime
