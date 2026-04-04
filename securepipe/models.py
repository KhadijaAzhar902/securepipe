"""Core data model: severities, findings and scan results."""

import hashlib
from enum import StrEnum
from typing import Any

from pydantic import BaseModel, Field


class Severity(StrEnum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"

    @property
    def rank(self) -> int:
        """Higher is worse."""
        return SEVERITY_RANK[self]

    @classmethod
    def parse(cls, value: "str | Severity") -> "Severity":
        try:
            return cls(str(value.value if isinstance(value, Severity) else value).lower())
        except ValueError:
            raise ValueError(
                f"unknown severity '{value}'; use one of: {', '.join(s.value for s in cls)}"
            ) from None


SEVERITY_RANK = {
    Severity.INFO: 0,
    Severity.LOW: 1,
    Severity.MEDIUM: 2,
    Severity.HIGH: 3,
    Severity.CRITICAL: 4,
}
SEVERITY_ORDER = [Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW, Severity.INFO]


def severity_from_cvss(score: float) -> Severity:
    """CVSS v3 qualitative rating scale."""
    if score >= 9.0:
        return Severity.CRITICAL
    if score >= 7.0:
        return Severity.HIGH
    if score >= 4.0:
        return Severity.MEDIUM
    if score > 0:
        return Severity.LOW
    return Severity.INFO


def make_fingerprint(scanner: str, rule_id: str, path: str, key: str) -> str:
    """Stable identity for a finding: survives line moves, changes if the subject changes."""
    raw = "\x1f".join((scanner, rule_id, path.replace("\\", "/"), key))
    return hashlib.sha256(raw.encode()).hexdigest()[:24]


class Finding(BaseModel):
    scanner: str
    rule_id: str
    title: str
    severity: Severity
    description: str = ""
    file: str = ""
    line: int | None = None
    remediation: str = ""
    cwe: str | None = None
    cvss: float | None = None
    references: list[str] = []
    key: str = ""  # subject used for the fingerprint (package@version+id, secret hash, ...)
    fingerprint: str = ""
    metadata: dict[str, Any] = Field(default_factory=dict)
    waived: bool = False
    waiver_reason: str | None = None
    original_severity: Severity | None = None

    def model_post_init(self, __context: Any) -> None:
        if not self.fingerprint:
            self.fingerprint = make_fingerprint(
                self.scanner, self.rule_id, self.file, self.key or self.title
            )


class ScannerRun(BaseModel):
    name: str
    enabled: bool = True
    findings: int = 0
    files_examined: int = 0
    duration_s: float = 0.0
    error: str | None = None
    notes: list[str] = []
