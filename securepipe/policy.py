"""Configurable security policy: thresholds, rule tuning, waivers and per-scanner options."""

from datetime import date
from fnmatch import fnmatch
from pathlib import Path
from typing import Any

import yaml
from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from securepipe.models import SEVERITY_ORDER, Finding, Severity

SCANNERS = ("dependencies", "secrets", "dockerfile", "workflows", "infrastructure")


class Strict(BaseModel):
    model_config = ConfigDict(extra="forbid")  # typos in a policy must not silently pass


class Waiver(Strict):
    rule: str | None = None  # glob, e.g. "SP-SEC-*"
    path: str | None = None  # glob, e.g. "tests/**"
    fingerprint: str | None = None
    reason: str = Field(min_length=3)
    expires: date | None = None

    @model_validator(mode="after")
    def _has_target(self) -> "Waiver":
        if not (self.rule or self.path or self.fingerprint):
            raise ValueError("a waiver needs at least one of: rule, path, fingerprint")
        return self

    def expired(self, today: date) -> bool:
        return self.expires is not None and self.expires < today

    def matches(self, f: Finding) -> bool:
        if self.fingerprint and self.fingerprint != f.fingerprint:
            return False
        if self.rule and not fnmatch(f.rule_id, self.rule):
            return False
        if self.path and not fnmatch(f.file.replace("\\", "/"), self.path):
            return False
        return True


class RuleTuning(Strict):
    disable: list[str] = []
    severity_overrides: dict[str, Severity] = {}


class DependencyOptions(Strict):
    ignore_vulns: list[str] = []
    include_dev: bool = True
    osv_online: bool = False  # query api.osv.dev in addition to the bundled advisory data
    advisory_files: list[str] = []  # extra local OSV-style JSON files


class SecretOptions(Strict):
    history: bool = True
    max_commits: int = Field(5000, ge=1, le=1_000_000)
    entropy_threshold: float = Field(4.2, ge=2.0, le=8.0)
    scan_working_tree: bool = True


class Policy(Strict):
    version: int = 1
    fail_on: Severity = Severity.HIGH
    max_findings: dict[Severity, int] = {}
    min_score: float | None = Field(None, ge=0, le=100)
    fail_on_regression: bool = False
    scanners: dict[str, bool] = {}
    rules: RuleTuning = RuleTuning()
    allowlist: list[Waiver] = []
    dependencies: DependencyOptions = DependencyOptions()
    secrets: SecretOptions = SecretOptions()
    ignore_paths: list[str] = []

    @field_validator("scanners")
    @classmethod
    def _known_scanners(cls, v: dict[str, bool]) -> dict[str, bool]:
        unknown = set(v) - set(SCANNERS)
        if unknown:
            raise ValueError(f"unknown scanners: {', '.join(sorted(unknown))}")
        return v

    def enabled(self, scanner: str) -> bool:
        return self.scanners.get(scanner, True)

    def apply(self, findings: list[Finding], today: date | None = None) -> list[str]:
        """Tune severities, drop disabled rules and mark waived findings. Returns notes."""
        today = today or date.today()
        notes: list[str] = []
        live = []
        for w in self.allowlist:
            if w.expired(today):
                notes.append(f"waiver expired on {w.expires}: {w.rule or w.path or w.fingerprint}")
            else:
                live.append(w)
        keep: list[Finding] = []
        for f in findings:
            if any(fnmatch(f.rule_id, pat) for pat in self.rules.disable):
                continue
            if any(fnmatch(f.file.replace("\\", "/"), pat) for pat in self.ignore_paths):
                continue
            override = self.rules.severity_overrides.get(f.rule_id)
            if override and override != f.severity:
                f.original_severity, f.severity = f.severity, override
            for w in live:
                if w.matches(f):
                    f.waived, f.waiver_reason = True, w.reason
                    break
            keep.append(f)
        findings[:] = keep
        return notes

    def evaluate(
        self, findings: list[Finding], score: float, regression_new: int = 0
    ) -> "GateResult":
        active = [f for f in findings if not f.waived]
        reasons: list[str] = []
        worst = max((f.severity.rank for f in active), default=-1)
        if worst >= self.fail_on.rank:
            n = sum(1 for f in active if f.severity.rank >= self.fail_on.rank)
            reasons.append(f"{n} finding(s) at or above '{self.fail_on.value}'")
        for sev in SEVERITY_ORDER:
            limit = self.max_findings.get(sev)
            count = sum(1 for f in active if f.severity == sev)
            if limit is not None and count > limit:
                reasons.append(f"{count} {sev.value} finding(s) exceed the limit of {limit}")
        if self.min_score is not None and score < self.min_score:
            reasons.append(f"security score {score} is below the minimum {self.min_score}")
        if self.fail_on_regression and regression_new:
            reasons.append(f"{regression_new} new finding(s) compared with the baseline")
        return GateResult(passed=not reasons, reasons=reasons, threshold=self.fail_on)


class GateResult(BaseModel):
    passed: bool
    reasons: list[str] = []
    threshold: Severity = Severity.HIGH


def parse_policy(text: str) -> Policy:
    try:
        raw: Any = yaml.safe_load(text) if text.strip() else {}
    except yaml.YAMLError as exc:
        raise ValueError(f"invalid YAML: {exc}") from exc
    if raw is None:
        raw = {}
    if not isinstance(raw, dict):
        raise ValueError("policy must be a YAML mapping")
    try:
        return Policy.model_validate(raw)
    except Exception as exc:
        errors = getattr(exc, "errors", None)
        if errors:
            raise ValueError(
                "; ".join(f"{'.'.join(str(p) for p in e['loc'])}: {e['msg']}" for e in errors())
            ) from exc
        raise


def load_policy(path: str | Path | None) -> Policy:
    if path is None:
        return Policy()
    p = Path(path)
    if not p.is_file():
        raise ValueError(f"policy file not found: {p}")
    return parse_policy(p.read_text(encoding="utf-8"))


DEFAULT_POLICY_YAML = """\
# SecurePipe policy. Every key is optional; unknown keys are rejected.
version: 1
fail_on: high            # critical | high | medium | low | info
max_findings: {}         # e.g. {critical: 0, high: 3}
min_score: null          # fail when the security score is below this (0-100)
fail_on_regression: false  # fail when findings are new relative to --baseline
scanners: {}             # e.g. {workflows: false}
rules:
  disable: []            # rule ids or globs, e.g. ["SP-DF-006", "SP-K8S-*"]
  severity_overrides: {} # e.g. {SP-DF-005: low}
allowlist: []            # - {rule: "SP-SEC-*", path: "tests/**", reason: "fixtures"}
dependencies:
  ignore_vulns: []
  include_dev: true
  osv_online: false
secrets:
  history: true
  max_commits: 5000
  entropy_threshold: 4.2
ignore_paths: []         # globs excluded from findings
"""
