"""Infrastructure configuration auditing: Kubernetes, docker-compose and Terraform."""

from __future__ import annotations

import re
from collections.abc import Iterator
from typing import Any

import yaml

from securepipe.models import Finding, Severity
from securepipe.scanners.base import Context, read_text

SCANNER = "infrastructure"
WORKLOADS = {"Pod", "Deployment", "StatefulSet", "DaemonSet", "ReplicaSet", "Job", "CronJob"}
COMPOSE_NAMES = ("docker-compose", "compose")


def _f(rule, title, sev, path, desc, fix, cwe=None, key=""):
    return Finding(
        scanner=SCANNER,
        rule_id=rule,
        title=title,
        severity=sev,
        file=path,
        description=desc,
        remediation=fix,
        cwe=cwe,
        key=key or title,
    )


def pod_spec(doc: dict[str, Any]) -> dict[str, Any] | None:
    kind = doc.get("kind")
    spec = doc.get("spec")
    if not isinstance(spec, dict):
        return None
    if kind == "Pod":
        return spec
    if kind == "CronJob":
        spec = (spec.get("jobTemplate") or {}).get("spec") or {}
    tmpl = (spec.get("template") or {}) if isinstance(spec, dict) else {}
    ps = tmpl.get("spec") if isinstance(tmpl, dict) else None
    return ps if isinstance(ps, dict) else None


def audit_k8s(doc: dict[str, Any], path: str) -> Iterator[Finding]:
    kind = doc.get("kind")
    if kind not in WORKLOADS:
        return
    name = str((doc.get("metadata") or {}).get("name", "?"))
    ps = pod_spec(doc)
    if ps is None:
        return
    ident = f"{kind}/{name}"
    for flag, rule, title in (
        ("hostNetwork", "SP-K8S-004", "hostNetwork enabled"),
        ("hostPID", "SP-K8S-005", "hostPID enabled"),
        ("hostIPC", "SP-K8S-005", "hostIPC enabled"),
    ):
        if ps.get(flag) is True:
            yield _f(
                rule,
                f"{ident}: {title}",
                Severity.HIGH,
                path,
                "Sharing host namespaces weakens container isolation.",
                f"Remove {flag}.",
                "CWE-668",
                f"{ident}:{flag}",
            )
    for v in ps.get("volumes") or []:
        if isinstance(v, dict) and isinstance(v.get("hostPath"), dict):
            yield _f(
                "SP-K8S-006",
                f"{ident}: hostPath volume '{v.get('name')}'",
                Severity.HIGH,
                path,
                "hostPath mounts expose the node filesystem.",
                "Use emptyDir, PVCs or projected volumes.",
                "CWE-668",
                f"{ident}:hostPath:{v.get('name')}",
            )
    psc = ps.get("securityContext") or {}
    for c in (ps.get("containers") or []) + (ps.get("initContainers") or []):
        if not isinstance(c, dict):
            continue
        cid = f"{ident}/{c.get('name', '?')}"
        sc = c.get("securityContext") or {}
        if sc.get("privileged") is True:
            yield _f(
                "SP-K8S-001",
                f"{cid}: privileged container",
                Severity.CRITICAL,
                path,
                "A privileged container has near-host-level access.",
                "Set privileged: false and add only the needed capabilities.",
                "CWE-250",
                f"{cid}:priv",
            )
        if sc.get("allowPrivilegeEscalation") is not False:
            yield _f(
                "SP-K8S-002",
                f"{cid}: privilege escalation not disabled",
                Severity.MEDIUM,
                path,
                "Processes may gain more privileges than their parent.",
                "Set securityContext.allowPrivilegeEscalation: false.",
                "CWE-269",
                f"{cid}:ape",
            )
        non_root = sc.get("runAsNonRoot", psc.get("runAsNonRoot"))
        uid = sc.get("runAsUser", psc.get("runAsUser"))
        if sc.get("runAsUser") == 0 or (non_root is not True and uid in (None, 0)):
            yield _f(
                "SP-K8S-003",
                f"{cid}: may run as root",
                Severity.MEDIUM,
                path,
                "No runAsNonRoot/non-zero runAsUser is enforced.",
                "Set runAsNonRoot: true and a numeric runAsUser.",
                "CWE-250",
                f"{cid}:root",
            )
        if sc.get("readOnlyRootFilesystem") is not True:
            yield _f(
                "SP-K8S-007",
                f"{cid}: writable root filesystem",
                Severity.LOW,
                path,
                "A writable root filesystem eases persistence for attackers.",
                "Set readOnlyRootFilesystem: true.",
                None,
                f"{cid}:rofs",
            )
        caps = (sc.get("capabilities") or {}).get("add") or []
        if any(str(x).upper() in ("ALL", "SYS_ADMIN", "NET_ADMIN") for x in caps):
            yield _f(
                "SP-K8S-008",
                f"{cid}: dangerous capabilities added",
                Severity.HIGH,
                path,
                f"Added capabilities: {caps}.",
                "Drop ALL and add back only what is required.",
                "CWE-250",
                f"{cid}:caps",
            )
        image = str(c.get("image", ""))
        if (
            image
            and "@sha256:" not in image
            and (":" not in image.split("/")[-1] or image.endswith(":latest"))
        ):
            yield _f(
                "SP-K8S-009",
                f"{cid}: image '{image}' not pinned",
                Severity.MEDIUM,
                path,
                "Untagged or latest images are mutable.",
                "Pin a version tag or digest.",
                "CWE-1104",
                f"{cid}:image",
            )
        res = c.get("resources") or {}
        if not (res.get("limits") or {}):
            yield _f(
                "SP-K8S-010",
                f"{cid}: no resource limits",
                Severity.LOW,
                path,
                "Unbounded containers can starve the node.",
                "Set CPU and memory limits.",
                "CWE-770",
                f"{cid}:limits",
            )


def audit_compose(doc: dict[str, Any], path: str) -> Iterator[Finding]:
    services = doc.get("services")
    if not isinstance(services, dict):
        return
    for name, svc in services.items():
        if not isinstance(svc, dict):
            continue
        if svc.get("privileged") is True:
            yield _f(
                "SP-DC-001",
                f"service '{name}' is privileged",
                Severity.CRITICAL,
                path,
                "Privileged mode disables most isolation.",
                "Remove privileged: true.",
                "CWE-250",
                f"{name}:priv",
            )
        vols = [
            str(v) if not isinstance(v, dict) else str(v.get("source", ""))
            for v in svc.get("volumes") or []
        ]
        if any("docker.sock" in v for v in vols):
            yield _f(
                "SP-DC-002",
                f"service '{name}' mounts the Docker socket",
                Severity.HIGH,
                path,
                "Access to docker.sock is equivalent to root on the host.",
                "Avoid mounting the socket or use a socket proxy.",
                "CWE-269",
                f"{name}:sock",
            )
        if svc.get("network_mode") == "host":
            yield _f(
                "SP-DC-003",
                f"service '{name}' uses host networking",
                Severity.MEDIUM,
                path,
                "Host networking removes network isolation.",
                "Use bridge networks with explicit ports.",
                "CWE-668",
                f"{name}:hostnet",
            )
        for port in svc.get("ports") or []:
            p = str(port)
            if (
                p.count(":") >= 1
                and not p.startswith(("127.0.0.1:", "localhost:", "[::1]:"))
                and re.match(r"^(\d+|0\.0\.0\.0:\d+):\d+", p)
                and p.startswith("0.0.0.0:")
            ):
                yield _f(
                    "SP-DC-004",
                    f"service '{name}' binds {p} on all interfaces",
                    Severity.LOW,
                    path,
                    "Explicit 0.0.0.0 publishes the port to every network.",
                    "Bind to 127.0.0.1 unless public exposure is intended.",
                    None,
                    f"{name}:{p}",
                )
        env = svc.get("environment") or {}
        pairs = (
            env.items()
            if isinstance(env, dict)
            else (str(e).partition("=")[::2] for e in env if isinstance(e, str))
        )
        for k, v in pairs:
            if (
                re.search(r"(PASSWORD|SECRET|TOKEN|API_?KEY)", str(k), re.I)
                and v
                and not str(v).startswith("$")
            ):
                yield _f(
                    "SP-DC-005",
                    f"service '{name}' hardcodes secret '{k}'",
                    Severity.HIGH,
                    path,
                    "Secrets committed in compose files leak through version control.",
                    "Use env_file, Docker secrets or ${VAR} substitution.",
                    "CWE-798",
                    f"{name}:{k}",
                )
        if str(svc.get("image", "")).endswith(":latest"):
            yield _f(
                "SP-DC-006",
                f"service '{name}' uses :latest",
                Severity.LOW,
                path,
                "Mutable tag.",
                "Pin a version.",
                "CWE-1104",
                f"{name}:latest",
            )


TF_RULES: list[tuple[str, str, Severity, re.Pattern[str], str, str, str | None]] = [
    (
        "SP-TF-001",
        "Security group open to the world",
        Severity.HIGH,
        re.compile(r'cidr_blocks\s*=\s*\[[^\]]*"0\.0\.0\.0/0"'),
        "Ingress from 0.0.0.0/0 exposes the resource to the internet.",
        "Restrict CIDR ranges to known networks.",
        "CWE-284",
    ),
    (
        "SP-TF-002",
        "Public S3 bucket ACL",
        Severity.HIGH,
        re.compile(r'acl\s*=\s*"public-read(-write)?"'),
        "Publicly readable/writable buckets leak data.",
        "Use private ACLs and bucket policies.",
        "CWE-732",
    ),
    (
        "SP-TF-003",
        "Hardcoded credential in Terraform",
        Severity.HIGH,
        re.compile(
            r'(?i)\b(password|secret_key|access_key|token)\s*=\s*"(?!\$\{|var\.)[^"\s]{6,}"'
        ),
        "Credentials in code are exposed to anyone with repository access.",
        "Use variables backed by a secret manager.",
        "CWE-798",
    ),
    (
        "SP-TF-004",
        "Storage encryption disabled",
        Severity.MEDIUM,
        re.compile(r"(?i)\b(encrypted|storage_encrypted|enable_encryption)\s*=\s*false"),
        "Unencrypted data at rest.",
        "Enable encryption.",
        "CWE-311",
    ),
    (
        "SP-TF-005",
        "Resource publicly accessible",
        Severity.HIGH,
        re.compile(r"(?i)\bpublicly_accessible\s*=\s*true"),
        "Database or resource is reachable from the internet.",
        "Set publicly_accessible = false.",
        "CWE-284",
    ),
    (
        "SP-TF-006",
        "Insecure TLS/HTTP configuration",
        Severity.MEDIUM,
        re.compile(
            r'(?i)(ssl_enforcement_enabled\s*=\s*false|protocol\s*=\s*"HTTP"\b|min_tls_version\s*=\s*"TLS1_0")'
        ),
        "Plain HTTP or legacy TLS allows interception.",
        "Require HTTPS and TLS 1.2+.",
        "CWE-319",
    ),
]


def audit_terraform(text: str, path: str) -> Iterator[Finding]:
    for rule, title, sev, rx, desc, fix, cwe in TF_RULES:
        for m in rx.finditer(text):
            line = text.count("\n", 0, m.start()) + 1
            f = _f(rule, title, sev, path, desc, fix, cwe, f"{rule}:{m.group(0)[:60]}")
            f.line = line
            yield f


def is_k8s_candidate(name: str) -> bool:
    return name.endswith((".yaml", ".yml"))


def is_compose(name: str) -> bool:
    n = name.lower()
    return n.endswith((".yaml", ".yml")) and any(n.startswith(c) for c in COMPOSE_NAMES)


def scan(ctx: Context) -> Iterator[Finding]:
    for p in ctx.files:
        rel = ctx.rel(p)
        if rel.startswith(".github/"):
            continue
        name = p.name.lower()
        if name.endswith(".tf"):
            text = read_text(p)
            if text is not None:
                yield from audit_terraform(text, rel)
        elif is_k8s_candidate(name):
            text = read_text(p)
            if text is None or not ("kind:" in text or "services:" in text):
                continue
            try:
                docs = [d for d in yaml.safe_load_all(text) if isinstance(d, dict)]
            except yaml.YAMLError:
                continue
            for d in docs:
                if is_compose(name) or "services" in d and "kind" not in d:
                    yield from audit_compose(d, rel)
                else:
                    yield from audit_k8s(d, rel)


def count(ctx: Context) -> int:
    return sum(
        1
        for p in ctx.files
        if p.name.lower().endswith((".tf", ".yaml", ".yml"))
        and not ctx.rel(p).startswith(".github/")
    )
