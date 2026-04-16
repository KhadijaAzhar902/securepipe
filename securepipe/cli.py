"""Command-line interface. Exit codes: 0 gate passed, 1 gate failed, 2 usage/runtime error."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

import httpx

from securepipe import __version__
from securepipe.engine import run_audit, sbom_for
from securepipe.models import Report, Severity
from securepipe.policy import DEFAULT_POLICY_YAML, Policy, load_policy
from securepipe.reports import FORMATS, render

EXIT_OK, EXIT_GATE, EXIT_ERROR = 0, 1, 2
SEV_MARK = {"critical": "CRIT", "high": "HIGH", "medium": "MED ", "low": "LOW ", "info": "INFO"}


class CliError(Exception):
    pass


def _load_report(path: str) -> Report:
    try:
        return Report.model_validate_json(Path(path).read_text("utf-8"))
    except (OSError, ValueError) as exc:
        raise CliError(f"cannot read baseline report '{path}': {exc}") from exc


def text_summary(report: Report, limit: int = 25) -> str:
    c = report.counts
    out = [
        f"SecurePipe {__version__} - {report.target}",
        f"Risk score: {report.score:g}/100 (grade {report.grade})   "
        f"critical={c.get('critical', 0)} high={c.get('high', 0)} medium={c.get('medium', 0)} "
        f"low={c.get('low', 0)} info={c.get('info', 0)} waived={c.get('waived', 0)}",
        "",
    ]
    for f in report.findings[:limit]:
        loc = f"{f.file}:{f.line}" if f.line else f.file
        w = " [waived]" if f.waived else ""
        out.append(f"  [{SEV_MARK[f.severity.value]}] {f.rule_id:<14} {loc} - {f.title}{w}")
    if len(report.findings) > limit:
        out.append(f"  ... and {len(report.findings) - limit} more (use --format json for all)")
    if report.recommendations:
        out += ["", "Top recommendations:"]
        out += [f"  {r.priority}. {r.title} (+{r.impact} pts)" for r in report.recommendations[:5]]
    if report.regression:
        g = report.regression
        out += [
            "",
            f"Regression vs {g.baseline_id}: {len(g.new)} new, {len(g.fixed)} fixed, "
            f"{len(g.worsened)} worsened (score {g.score_delta:+})",
        ]
    for n in report.notes:
        out.append(f"  note: {n}")
    out += [
        "",
        f"Gate: {'PASSED' if report.gate.passed else 'FAILED'} (fail on {report.gate.threshold})",
    ]
    out += [f"  - {r}" for r in report.gate.reasons]
    return "\n".join(out)


def cmd_scan(args: argparse.Namespace) -> int:
    policy = load_policy(args.policy) if args.policy else Policy()
    update: dict = {}
    if args.fail_on:
        update["fail_on"] = Severity.parse(args.fail_on)
    if args.min_score is not None:
        update["min_score"] = args.min_score
    if args.fail_on_regression:
        update["fail_on_regression"] = True
    if update:
        policy = Policy.model_validate(
            {
                **policy.model_dump(mode="json"),
                **{k: (v.value if isinstance(v, Severity) else v) for k, v in update.items()},
            }
        )
    if args.no_history:
        policy.secrets.history = False
    if args.osv_online:
        policy.dependencies.osv_online = True
    baseline = _load_report(args.baseline) if args.baseline else None
    client = httpx.Client() if policy.dependencies.osv_online else None
    try:
        report = run_audit(Path(args.path), policy, baseline, osv_client=client)
    except NotADirectoryError as exc:
        raise CliError(str(exc)) from exc
    finally:
        if client:
            client.close()
    if args.sbom_out:
        Path(args.sbom_out).write_text(json.dumps(sbom_for(report), indent=2), "utf-8")
    body = text_summary(report) if args.format == "text" else render(report, args.format)[0]
    if args.output:
        Path(args.output).write_text(body, "utf-8")
        print(f"wrote {args.format} report to {args.output}", file=sys.stderr)
        if args.format != "text":
            print(text_summary(report), file=sys.stderr)
    else:
        print(body)
    return EXIT_OK if report.gate.passed else EXIT_GATE


def cmd_sbom(args: argparse.Namespace) -> int:
    policy = Policy.model_validate(
        {
            "scanners": {
                "secrets": False,
                "dockerfile": False,
                "workflows": False,
                "infrastructure": False,
            }
        }
    )
    report = run_audit(Path(args.path), policy)
    body = json.dumps(sbom_for(report), indent=2)
    if args.output:
        Path(args.output).write_text(body, "utf-8")
        print(
            f"wrote SBOM with {len(report.components)} components to {args.output}", file=sys.stderr
        )
    else:
        print(body)
    return EXIT_OK


def cmd_policy(args: argparse.Namespace) -> int:
    if args.action == "init":
        print(DEFAULT_POLICY_YAML, end="")
        return EXIT_OK
    p = load_policy(args.file)
    print(f"policy OK (fail_on={p.fail_on.value}, waivers={len(p.allowlist)})")
    return EXIT_OK


def cmd_history(args: argparse.Namespace) -> int:
    from securepipe.config import Settings
    from securepipe.db import Store

    rows = Store(args.db or Settings().db_url).list(args.limit)
    if not rows:
        print("no scans recorded")
    for r in rows:
        print(
            f"{r['id']}  {r['created_at'][:19]}  {r['target']:<24} {r['score']:>5g} {r['grade']}  "
            f"{r['total']:>3} findings  {'pass' if r['passed'] else 'FAIL'}"
        )
    return EXIT_OK


def cmd_serve(args: argparse.Namespace) -> int:
    import uvicorn

    from securepipe.api import create_app
    from securepipe.config import Settings

    settings = Settings()
    if args.db:
        settings.db_url = args.db
    uvicorn.run(create_app(settings), host=args.host, port=args.port, log_level="info")
    return EXIT_OK


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="securepipe", description="DevSecOps and CI/CD security auditing."
    )
    p.add_argument("--version", action="version", version=f"securepipe {__version__}")
    sub = p.add_subparsers(dest="command", required=True)

    s = sub.add_parser("scan", help="audit a directory")
    s.add_argument("path")
    s.add_argument("--policy", help="policy YAML file")
    s.add_argument("--format", choices=["text", *FORMATS], default="text")
    s.add_argument("--output", "-o", help="write the report here instead of stdout")
    s.add_argument("--sbom-out", help="also write a CycloneDX SBOM here")
    s.add_argument(
        "--fail-on", choices=[x.value for x in Severity], help="override the failure threshold"
    )
    s.add_argument("--min-score", type=float, help="fail when the risk score is below this")
    s.add_argument("--baseline", help="earlier JSON report to detect regressions against")
    s.add_argument(
        "--fail-on-regression", action="store_true", help="fail on new or worsened findings"
    )
    s.add_argument("--no-history", action="store_true", help="skip git history secret scanning")
    s.add_argument("--osv-online", action="store_true", help="also query api.osv.dev (network)")
    s.set_defaults(fn=cmd_scan)

    b = sub.add_parser("sbom", help="generate a CycloneDX SBOM")
    b.add_argument("path")
    b.add_argument("--output", "-o")
    b.set_defaults(fn=cmd_sbom)

    po = sub.add_parser("policy", help="policy helpers")
    po.add_argument("action", choices=["validate", "init"])
    po.add_argument("file", nargs="?")
    po.set_defaults(fn=cmd_policy)

    h = sub.add_parser("history", help="list stored scans")
    h.add_argument("--db", help="SQLAlchemy URL (default: SECUREPIPE_DB_URL)")
    h.add_argument("--limit", type=int, default=20)
    h.set_defaults(fn=cmd_history)

    sv = sub.add_parser("serve", help="run the API and dashboard")
    sv.add_argument("--host", default="127.0.0.1")
    sv.add_argument("--port", type=int, default=8000)
    sv.add_argument("--db")
    sv.set_defaults(fn=cmd_serve)
    return p


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.command == "policy" and args.action == "validate" and not args.file:
        parser.error("policy validate requires a FILE")
    try:
        return args.fn(args)
    except (CliError, ValueError, OSError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return EXIT_ERROR


if __name__ == "__main__":
    sys.exit(main())
