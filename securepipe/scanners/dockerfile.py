"""Dockerfile security auditing."""

from __future__ import annotations

import re
from collections.abc import Iterator

from securepipe.models import Finding, Severity
from securepipe.scanners.base import Context, read_text

SCANNER = "dockerfile"
SECRET_NAME = re.compile(
    r"(PASSWORD|PASSWD|SECRET|TOKEN|API[_-]?KEY|PRIVATE[_-]?KEY|CREDENTIAL)", re.I
)
PIPE_SHELL = re.compile(r"(curl|wget)\b[^|;&]*\|\s*(sudo\s+)?(ba|z)?sh\b")


CODE_SUFFIXES = {
    ".py",
    ".js",
    ".ts",
    ".md",
    ".txt",
    ".json",
    ".yml",
    ".yaml",
    ".toml",
    ".rst",
    ".html",
}


def is_dockerfile(name: str) -> bool:
    """Dockerfile, Dockerfile.<variant>, <name>.dockerfile - but not dockerfile.py and friends."""
    n = name.lower()
    if n == "dockerfile" or n.endswith(".dockerfile"):
        return True
    if n.startswith("dockerfile."):
        return "." + n.rsplit(".", 1)[1] not in CODE_SUFFIXES
    return False


def logical_lines(text: str) -> list[tuple[int, str]]:
    """Join backslash continuations; return (starting line, instruction text)."""
    out: list[tuple[int, str]] = []
    buf, start = "", 0
    for i, raw in enumerate(text.splitlines(), 1):
        s = raw.strip()
        if not buf and (not s or s.startswith("#")):
            continue
        if not buf:
            start = i
        if s.endswith("\\"):
            buf += s[:-1] + " "
            continue
        out.append((start, (buf + s).strip()))
        buf = ""
    if buf:
        out.append((start, buf.strip()))
    return out


def _f(rule, title, sev, path, line, desc, fix, cwe=None, key=""):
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


def audit(text: str, path: str) -> Iterator[Finding]:
    instr = logical_lines(text)
    if not any(w.upper().startswith("FROM ") for _, w in instr):
        return
    user_seen = health = False
    last_user = None
    for line, ins in instr:
        op, _, rest = ins.partition(" ")
        op = op.upper()
        rest = rest.strip()
        if op == "FROM":
            image = rest.split()[0] if rest else ""
            if image.lower() != "scratch" and "$" not in image:
                if "@sha256:" not in image:
                    tag = image.rsplit(":", 1)[1] if ":" in image.split("/")[-1] else ""
                    if tag in ("", "latest"):
                        yield _f(
                            "SP-DF-001",
                            "Base image uses 'latest' or no tag",
                            Severity.MEDIUM,
                            path,
                            line,
                            f"'{image}' is not pinned, so builds are not reproducible.",
                            "Pin an explicit version tag, ideally a digest (image@sha256:...).",
                            "CWE-1104",
                            image,
                        )
        elif op == "USER":
            user_seen = True
            last_user = rest.split(":")[0].strip().lower()
        elif op == "HEALTHCHECK":
            health = True
        elif op == "ADD":
            args = [a for a in rest.split() if not a.startswith("--")]
            if args and re.match(r"https?://", args[0]):
                yield _f(
                    "SP-DF-004",
                    "ADD fetches a remote URL",
                    Severity.MEDIUM,
                    path,
                    line,
                    "ADD from a URL is unverified and cannot be cached or checksummed.",
                    "Use curl/wget with a checksum verification, or COPY a vetted artifact.",
                    "CWE-494",
                    ins,
                )
            elif not any(a.endswith((".tar", ".tar.gz", ".tgz", ".tar.xz")) for a in args):
                yield _f(
                    "SP-DF-003",
                    "ADD used where COPY suffices",
                    Severity.LOW,
                    path,
                    line,
                    "ADD has implicit extraction and URL behaviour that COPY does not.",
                    "Use COPY unless you need tar auto-extraction.",
                    "CWE-829",
                    ins,
                )
        elif op in ("ENV", "ARG"):
            name = re.split(r"[=\s]", rest, maxsplit=1)[0]
            value = rest[len(name) :].lstrip("= ").strip()
            if (
                SECRET_NAME.search(name)
                and value
                and value not in ('""', "''")
                and not value.startswith("$")
            ):
                yield _f(
                    "SP-DF-005",
                    f"Secret-like {op} '{name}' has a baked-in value",
                    Severity.HIGH,
                    path,
                    line,
                    "Values in ENV/ARG are stored in image layers and visible via docker history.",
                    "Inject secrets at runtime or use BuildKit secret mounts.",
                    "CWE-798",
                    f"{op}:{name}",
                )
        elif op == "RUN":
            if PIPE_SHELL.search(rest):
                yield _f(
                    "SP-DF-006",
                    "Remote script piped into a shell",
                    Severity.HIGH,
                    path,
                    line,
                    "Downloading and executing code in one step bypasses integrity verification.",
                    "Download, verify a checksum or signature, then execute.",
                    "CWE-494",
                    rest[:80],
                )
            if re.search(r"\bapt-get\s+install\b", rest):
                if "-y" not in rest and "--yes" not in rest and "-qq" not in rest:
                    yield _f(
                        "SP-DF-007",
                        "apt-get install without -y",
                        Severity.LOW,
                        path,
                        line,
                        "Non-interactive builds can hang waiting for confirmation.",
                        "Add -y (and --no-install-recommends).",
                        None,
                        rest[:80],
                    )
                if "--no-install-recommends" not in rest:
                    yield _f(
                        "SP-DF-008",
                        "apt-get install without --no-install-recommends",
                        Severity.LOW,
                        path,
                        line,
                        "Recommended packages enlarge the image and attack surface.",
                        "Add --no-install-recommends.",
                        None,
                        rest[:80],
                    )
                if "rm -rf /var/lib/apt/lists" not in rest:
                    yield _f(
                        "SP-DF-009",
                        "apt cache not cleaned in the same layer",
                        Severity.INFO,
                        path,
                        line,
                        "Leaving package lists enlarges the layer.",
                        "Append '&& rm -rf /var/lib/apt/lists/*' to the same RUN.",
                        None,
                        rest[:80],
                    )
            if re.search(r"\bchmod\s+(-R\s+)?0?777\b", rest):
                yield _f(
                    "SP-DF-010",
                    "World-writable permissions (chmod 777)",
                    Severity.MEDIUM,
                    path,
                    line,
                    "chmod 777 lets any process modify the target.",
                    "Grant the minimum permissions, e.g. 755 or 644.",
                    "CWE-732",
                    rest[:80],
                )
            if re.search(r"\bsudo\b", rest):
                yield _f(
                    "SP-DF-011",
                    "sudo used inside the image build",
                    Severity.LOW,
                    path,
                    line,
                    "sudo is unnecessary in a build and widens privilege.",
                    "Switch USER explicitly instead.",
                    None,
                    rest[:80],
                )
            if re.search(r"\bpip3?\s+install\b", rest) and "--no-cache-dir" not in rest:
                yield _f(
                    "SP-DF-012",
                    "pip install without --no-cache-dir",
                    Severity.INFO,
                    path,
                    line,
                    "The pip cache inflates the image.",
                    "Use pip install --no-cache-dir.",
                    None,
                    rest[:80],
                )
            if re.search(
                r"(--trusted-host|--no-check-certificate|\bcurl\b[^|]*\s-k\b|--insecure)", rest
            ):
                yield _f(
                    "SP-DF-013",
                    "TLS verification disabled",
                    Severity.HIGH,
                    path,
                    line,
                    "Disabling certificate checks permits man-in-the-middle tampering.",
                    "Remove the insecure flag and fix the certificate chain.",
                    "CWE-295",
                    rest[:80],
                )
        elif op == "EXPOSE" and re.search(r"\b22\b", rest):
            yield _f(
                "SP-DF-014",
                "SSH port 22 exposed",
                Severity.MEDIUM,
                path,
                line,
                "Containers should not run an SSH daemon.",
                "Use docker exec / orchestrator access.",
                None,
                rest,
            )
    if not user_seen or last_user in ("root", "0"):
        yield _f(
            "SP-DF-002",
            "Container runs as root",
            Severity.HIGH,
            path,
            1,
            "No non-root USER is set, so a compromise yields root in the container.",
            "Create an unprivileged user and add a USER instruction.",
            "CWE-250",
            "root-user",
        )
    if not health:
        yield _f(
            "SP-DF-015",
            "No HEALTHCHECK defined",
            Severity.LOW,
            path,
            1,
            "Orchestrators cannot detect an unhealthy container.",
            "Add a HEALTHCHECK instruction.",
            None,
            "healthcheck",
        )


def scan(ctx: Context) -> Iterator[Finding]:
    for p in ctx.files:
        if is_dockerfile(p.name):
            text = read_text(p)
            if text is not None:
                yield from audit(text, ctx.rel(p))


def count(ctx: Context) -> int:
    return sum(1 for p in ctx.files if is_dockerfile(p.name))
