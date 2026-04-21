"""Secret detection in the working tree and in git history. Matches are always redacted."""

from __future__ import annotations

import hashlib
import math
import os
import re
import shutil

# subprocess is only ever used with a fixed argv and an absolute git path, never a shell.
import subprocess  # nosec B404
from collections.abc import Iterator
from dataclasses import dataclass

from securepipe.models import Finding, Severity
from securepipe.scanners.base import Context, read_text

SCANNER = "secrets"


@dataclass(frozen=True)
class Rule:
    id: str
    title: str
    severity: Severity
    pattern: re.Pattern[str]
    group: int = 0


RULES: list[Rule] = [
    Rule(
        "SP-SEC-001",
        "AWS access key ID",
        Severity.CRITICAL,
        re.compile(r"\b((?:AKIA|ASIA)[0-9A-Z]{16})\b"),
    ),
    Rule(
        "SP-SEC-002",
        "Private key block",
        Severity.CRITICAL,
        re.compile(r"(-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY(?: BLOCK)?-----)"),
    ),
    Rule(
        "SP-SEC-003",
        "GitHub token",
        Severity.CRITICAL,
        re.compile(r"\b(gh[pousr]_[A-Za-z0-9]{36,255})\b"),
    ),
    Rule(
        "SP-SEC-004",
        "Slack token",
        Severity.HIGH,
        re.compile(r"\b(xox[abprs]-[A-Za-z0-9-]{10,72})\b"),
    ),
    Rule(
        "SP-SEC-005",
        "Stripe live secret key",
        Severity.CRITICAL,
        re.compile(r"\b((?:sk|rk)_live_[0-9A-Za-z]{16,99})\b"),
    ),
    Rule(
        "SP-SEC-006", "Google API key", Severity.HIGH, re.compile(r"\b(AIza[0-9A-Za-z_\-]{35})\b")
    ),
    Rule(
        "SP-SEC-007",
        "JSON Web Token",
        Severity.MEDIUM,
        re.compile(r"\b(eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,})\b"),
    ),
    Rule(
        "SP-SEC-008",
        "Credentials in connection URL",
        Severity.HIGH,
        re.compile(r"\b[a-z][a-z0-9+.-]{2,15}://[^\s:/@'\"]{1,64}:([^\s:/@'\"]{4,64})@[\w.-]+"),
    ),
    Rule(
        "SP-SEC-009",
        "Hard-coded secret assignment",
        Severity.MEDIUM,
        re.compile(
            r"(?i)\b[\w.-]*(?:secret|passwd|password|api[_-]?key|token|auth[_-]?key)[\w.-]*"
            r"\s*[:=]\s*['\"]([^'\"\s]{8,})['\"]"
        ),
        1,
    ),
]
PLACEHOLDER = re.compile(
    r"(?i)^(?:changeme|change-me|password|passwd|secret|example|your[-_ ]?.*|<.*>|"
    r"\$\{.*\}|\{\{.*\}\}|"
    r"x{4,}|\*{4,}|test|dummy|placeholder|none|null|true|false)$"
)
SKIP_EXT = {
    ".png",
    ".jpg",
    ".jpeg",
    ".gif",
    ".ico",
    ".pdf",
    ".zip",
    ".gz",
    ".woff",
    ".woff2",
    ".pyc",
    ".so",
    ".exe",
    ".lock",
    ".svg",
    ".min.js",
}


def entropy(s: str) -> float:
    if not s:
        return 0.0
    n = len(s)
    freq: dict[str, int] = {}
    for ch in s:
        freq[ch] = freq.get(ch, 0) + 1
    return -sum(c / n * math.log2(c / n) for c in freq.values())


def redact(s: str) -> str:
    if len(s) <= 8:
        return "*" * len(s)
    return f"{s[:4]}…{s[-2:]} ({len(s)} chars)"


def digest(s: str) -> str:
    return hashlib.sha256(s.encode("utf-8", "replace")).hexdigest()[:16]


@dataclass(frozen=True)
class Hit:
    rule: Rule
    secret: str
    line: int


def scan_line(line: str, lineno: int, threshold: float) -> Iterator[Hit]:
    if "securepipe:ignore" in line:
        return  # explicit, reviewable inline suppression
    if len(line) > 2000:
        line = line[:2000]  # minified/huge lines: bound regex work
    for rule in RULES:
        for m in rule.pattern.finditer(line):
            secret = m.group(rule.group or 1) if rule.pattern.groups else m.group(0)
            if rule.id == "SP-SEC-009" and (
                PLACEHOLDER.match(secret) or entropy(secret) < threshold
            ):
                continue
            if rule.id == "SP-SEC-008" and PLACEHOLDER.match(secret):
                continue
            yield Hit(rule, secret, lineno)


def scan_text(text: str, threshold: float) -> Iterator[Hit]:
    for i, line in enumerate(text.splitlines(), 1):
        yield from scan_line(line, i, threshold)


def _finding(hit: Hit, path: str, *, commit: str | None, present: bool | None) -> Finding:
    where = f" in commit {commit[:10]}" if commit else ""
    still = (
        ""
        if present is None
        else (
            " It is still present at HEAD."
            if present
            else " It is no longer at HEAD but remains in history."
        )
    )
    return Finding(
        scanner=SCANNER,
        rule_id=hit.rule.id,
        title=f"{hit.rule.title}{' (git history)' if commit else ''}",
        severity=hit.rule.severity,
        file=path,
        line=hit.line,
        cwe="CWE-798",
        description=f"Matched {redact(hit.secret)}{where}.{still}",
        remediation=(
            "Revoke and rotate the credential immediately, then purge it from history "
            "(git filter-repo / BFG) and add secret scanning to pre-commit."
            if commit
            else "Remove the secret, rotate it, and load it from a secret manager or environment."
        ),
        key=f"{hit.rule.id}:{digest(hit.secret)}",
        metadata={
            "commit": commit,
            "redacted": redact(hit.secret),
            "present_at_head": present,
            "source": "history" if commit else "working-tree",
        },
    )


def scan_working_tree(ctx: Context) -> tuple[list[Finding], set[str]]:
    out: list[Finding] = []
    digests: set[str] = set()
    thr = ctx.policy.secrets.entropy_threshold
    for p in ctx.files:
        if p.suffix.lower() in SKIP_EXT:
            continue
        text = read_text(p)
        if text is None or "\x00" in text[:4096]:
            continue
        for h in scan_text(text, thr):
            digests.add(f"{h.rule.id}:{digest(h.secret)}")
            out.append(_finding(h, ctx.rel(p), commit=None, present=None))
    return out, digests


def _git(root: str, *args: str) -> subprocess.CompletedProcess[bytes]:
    env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
    env.update({"GIT_CONFIG_NOSYSTEM": "1", "GIT_TERMINAL_PROMPT": "0"})
    git = shutil.which("git")
    if git is None:
        raise FileNotFoundError("git executable not found on PATH")
    return subprocess.run(  # noqa: S603  # nosec B603
        [git, "-c", "safe.directory=*", "-c", "core.fsmonitor=false", "-C", root, *args],
        capture_output=True,
        timeout=120,
        env=env,
        check=False,
    )


def is_git_repo(root: str) -> bool:
    try:
        return _git(root, "rev-parse", "--git-dir").returncode == 0
    except (OSError, subprocess.SubprocessError):
        return False


def scan_history(
    ctx: Context, head_digests: set[str], notes: list[str] | None = None
) -> Iterator[Finding]:
    root = str(ctx.root)
    opts = ctx.policy.secrets
    cp = _git(
        root,
        "log",
        "--all",
        "--no-color",
        "--no-ext-diff",
        "--no-textconv",
        "--relative",
        "-p",
        "-U0",
        f"--max-count={opts.max_commits}",
        "--format=@@COMMIT %H",
        "--",
        ".",
    )
    if cp.returncode != 0:
        if notes is not None:
            notes.append("git history scan failed: " + cp.stderr.decode("utf-8", "replace")[:200])
        return
    commit = path = None
    lineno = 0
    seen: set[tuple[str, str, str]] = set()
    for raw in cp.stdout.decode("utf-8", errors="replace").splitlines():
        if raw.startswith("@@COMMIT "):
            commit, path = raw.split()[1], None
        elif raw.startswith("+++ "):
            path = raw[6:] if raw.startswith("+++ b/") else None
        elif raw.startswith("@@ "):
            m = re.search(r"\+(\d+)", raw)
            lineno = int(m.group(1)) - 1 if m else 0
        elif raw.startswith("+") and not raw.startswith("+++") and path and commit:
            lineno += 1
            if os.path.splitext(path)[1].lower() in SKIP_EXT:
                continue
            for h in scan_line(raw[1:], lineno, opts.entropy_threshold):
                k = (h.rule.id, digest(h.secret), path)
                if k in seen:
                    continue
                seen.add(k)
                present = f"{h.rule.id}:{digest(h.secret)}" in head_digests
                yield _finding(h, path, commit=commit, present=present)


def scan(ctx: Context, notes: list[str] | None = None) -> Iterator[Finding]:
    opts = ctx.policy.secrets
    head: set[str] = set()
    wt: list[Finding] = []
    if opts.scan_working_tree or opts.history:
        wt, head = scan_working_tree(ctx)
    if opts.scan_working_tree:
        yield from wt
    if opts.history and is_git_repo(str(ctx.root)):
        # Skip history findings that duplicate a working-tree finding for the same secret.
        wt_keys = {f.key for f in wt} if opts.scan_working_tree else set()
        for f in scan_history(ctx, head, notes):
            if f.key in wt_keys and f.metadata.get("present_at_head"):
                continue
            yield f


def count(ctx: Context) -> int:
    return len(ctx.files)
