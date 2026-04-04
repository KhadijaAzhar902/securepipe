"""GitHub Actions workflow security analysis."""

from __future__ import annotations

import re
from collections.abc import Iterator
from typing import Any

import yaml

from securepipe.models import Finding, Severity
from securepipe.scanners.base import Context, read_text

SCANNER = "workflows"
SHA = re.compile(r"^[0-9a-f]{40}$")
INJECTABLE = re.compile(
    r"\$\{\{\s*(github\.event\.(issue|pull_request|comment|review|head_commit|pages|commits)"
    r"[^}]*\.(title|body|name|label|ref|message|email|default_branch|head_ref)"
    r"|github\.head_ref)\s*\}\}"
)
PIPE_SHELL = re.compile(r"(curl|wget)\b[^|;&]*\|\s*(sudo\s+)?(ba|z)?sh\b")
RISKY_TRIGGERS = {"pull_request_target", "workflow_run"}


def is_workflow(rel: str) -> bool:
    return rel.startswith(".github/workflows/") and rel.endswith((".yml", ".yaml"))


def _f(rule, title, sev, path, desc, fix, cwe=None, key="", line=None):
    return Finding(
        scanner=SCANNER,
        rule_id=rule,
        title=title,
        severity=sev,
        file=path,
        line=line,
        description=desc,
        remediation=fix,
        cwe=cwe,
        key=key or title,
    )


def _triggers(doc: dict[str, Any]) -> set[str]:
    on = doc.get("on", doc.get(True))  # YAML 1.1 parses bare `on` as True
    if isinstance(on, str):
        return {on}
    if isinstance(on, list):
        return {str(x) for x in on}
    if isinstance(on, dict):
        return {str(k) for k in on}
    return set()


def audit(text: str, path: str) -> Iterator[Finding]:
    try:
        doc = yaml.safe_load(text)
    except yaml.YAMLError as exc:
        yield _f(
            "SP-GHA-000",
            "Workflow is not valid YAML",
            Severity.LOW,
            path,
            f"Could not parse: {str(exc).splitlines()[0]}",
            "Fix the YAML syntax.",
            key="parse",
        )
        return
    if not isinstance(doc, dict):
        return
    triggers = _triggers(doc)
    top_perm = doc.get("permissions")
    if top_perm is None:
        yield _f(
            "SP-GHA-003",
            "No explicit permissions",
            Severity.MEDIUM,
            path,
            "Without a permissions block the token gets the repository default, often write-all.",
            "Add 'permissions: contents: read' at the top level and widen per job.",
            "CWE-250",
            "no-permissions",
        )
    elif top_perm in ("write-all",) or (
        isinstance(top_perm, dict) and "write" in top_perm.values()
    ):
        yield _f(
            "SP-GHA-004",
            "Broad workflow-level write permissions",
            Severity.MEDIUM,
            path,
            "Every job inherits write access.",
            "Grant write scopes only on the jobs that need them.",
            "CWE-250",
            "wide-permissions",
        )
    jobs = doc.get("jobs")
    if not isinstance(jobs, dict):
        return
    for jname, job in jobs.items():
        if not isinstance(job, dict):
            continue
        if job.get("permissions") == "write-all":
            yield _f(
                "SP-GHA-004",
                f"Job '{jname}' has write-all permissions",
                Severity.MEDIUM,
                path,
                "write-all grants every scope.",
                "List only required scopes.",
                "CWE-250",
                f"{jname}:write-all",
            )
        if job.get("secrets") == "inherit":
            yield _f(
                "SP-GHA-006",
                f"Job '{jname}' passes 'secrets: inherit'",
                Severity.MEDIUM,
                path,
                "All repository secrets reach the called workflow.",
                "Pass only the secrets that are needed.",
                "CWE-522",
                f"{jname}:inherit",
            )
        uses = job.get("uses")
        if isinstance(uses, str):
            yield from _check_uses(uses, path, jname)
        steps = job.get("steps")
        if not isinstance(steps, list):
            continue
        for i, step in enumerate(steps):
            if not isinstance(step, dict):
                continue
            u = step.get("uses")
            if isinstance(u, str):
                yield from _check_uses(u, path, jname)
                if u.startswith("actions/checkout") and triggers & RISKY_TRIGGERS:
                    ref = str((step.get("with") or {}).get("ref", ""))
                    if "head" in ref or "pull_request" in ref:
                        yield _f(
                            "SP-GHA-002",
                            "pull_request_target checks out untrusted PR code",
                            Severity.CRITICAL,
                            path,
                            "Running attacker-controlled code with a privileged token and secrets "
                            "enables repository takeover.",
                            "Use 'pull_request', or never execute the PR head in this trigger.",
                            "CWE-94",
                            f"{jname}:{i}:prt-checkout",
                        )
            run = step.get("run")
            if isinstance(run, str):
                if INJECTABLE.search(run):
                    yield _f(
                        "SP-GHA-005",
                        "Script injection via untrusted context in run:",
                        Severity.HIGH,
                        path,
                        "Attacker-controlled event fields are expanded into shell code.",
                        "Pass the value through an env var and quote it in the script.",
                        "CWE-78",
                        f"{jname}:{i}:injection",
                    )
                if PIPE_SHELL.search(run):
                    yield _f(
                        "SP-GHA-007",
                        "Remote script piped into a shell",
                        Severity.HIGH,
                        path,
                        "Executing downloaded code without verification.",
                        "Pin and verify a checksum before executing.",
                        "CWE-494",
                        f"{jname}:{i}:pipe",
                    )
                if re.search(r"echo\s+.*\$\{\{\s*secrets\.", run) and "::add-mask" not in run:
                    yield _f(
                        "SP-GHA-008",
                        "Secret echoed in a run step",
                        Severity.MEDIUM,
                        path,
                        "Secrets printed to logs can leak.",
                        "Never echo secrets; pass via env.",
                        "CWE-532",
                        f"{jname}:{i}:echo-secret",
                    )


def _check_uses(uses: str, path: str, job: str) -> Iterator[Finding]:
    if uses.startswith(("./", "docker://")):
        return
    if "@" not in uses:
        yield _f(
            "SP-GHA-001",
            f"Action '{uses}' has no version",
            Severity.HIGH,
            path,
            "Unversioned actions float to the default branch.",
            "Pin to a full commit SHA.",
            "CWE-829",
            f"{job}:{uses}",
        )
        return
    name, ref = uses.rsplit("@", 1)
    if not SHA.match(ref):
        first_party = name.startswith(("actions/", "github/"))
        yield _f(
            "SP-GHA-001",
            f"Action '{uses}' is not pinned to a commit SHA",
            Severity.LOW if first_party else Severity.MEDIUM,
            path,
            "Tags and branches are mutable; a compromised upstream can alter your pipeline.",
            "Pin to a full-length commit SHA and note the version in a comment.",
            "CWE-829",
            f"{job}:{uses}",
        )


def scan(ctx: Context) -> Iterator[Finding]:
    for p in ctx.files:
        if is_workflow(ctx.rel(p)):
            text = read_text(p)
            if text is not None:
                yield from audit(text, ctx.rel(p))


def count(ctx: Context) -> int:
    return sum(1 for p in ctx.files if is_workflow(ctx.rel(p)))
