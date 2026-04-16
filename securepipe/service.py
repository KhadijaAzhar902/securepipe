"""Application service: policy parsing, archive/path scanning and persistence."""

from __future__ import annotations

import shutil
import tempfile
from pathlib import Path

from securepipe.archive import extract_zip
from securepipe.config import Settings
from securepipe.db import Store
from securepipe.engine import run_audit
from securepipe.models import Report
from securepipe.policy import Policy, parse_policy


class ServiceError(ValueError):
    """A client-correctable problem (bad policy, forbidden path, unknown baseline)."""


class Service:
    def __init__(self, settings: Settings, store: Store | None = None) -> None:
        self.settings = settings
        self.store = store or Store(settings.db_url, settings.max_scans)

    def policy_from(self, text: str | None) -> Policy:
        if not text or not text.strip():
            return Policy()
        try:
            return parse_policy(text)
        except ValueError as exc:
            raise ServiceError(f"invalid policy: {exc}") from exc

    def baseline(self, baseline_id: str | None) -> Report | None:
        if not baseline_id:
            return None
        rep = self.store.get(baseline_id)
        if rep is None:
            raise ServiceError(f"baseline scan '{baseline_id}' not found")
        return rep

    def scan_archive(
        self, data: bytes, name: str, policy_text: str | None = None, baseline_id: str | None = None
    ) -> Report:
        policy, baseline = self.policy_from(policy_text), self.baseline(baseline_id)
        tmp = Path(tempfile.mkdtemp(prefix="securepipe-"))
        try:
            try:
                extract_zip(data, tmp)
            except ValueError as exc:
                raise ServiceError(str(exc)) from exc
            report = run_audit(tmp, policy, baseline, target_name=_clean_name(name))
        finally:
            shutil.rmtree(tmp, ignore_errors=True)
        self.store.save(report)
        return report

    def scan_path(
        self, path: str, policy_text: str | None = None, baseline_id: str | None = None
    ) -> Report:
        roots = self.settings.roots()
        if not roots:
            raise ServiceError(
                "server-side path scanning is disabled (no allowed roots configured)"
            )
        try:
            target = Path(path).resolve(strict=True)
        except (OSError, ValueError, RuntimeError) as exc:
            raise ServiceError("path does not exist") from exc
        if not any(target == r or r in target.parents for r in roots):
            raise ServiceError("path is outside the allowed roots")
        if not target.is_dir():
            raise ServiceError("path is not a directory")
        report = run_audit(target, self.policy_from(policy_text), self.baseline(baseline_id))
        self.store.save(report)
        return report


def _clean_name(name: str) -> str:
    base = Path(name.replace("\\", "/")).name or "upload"
    base = base[:-4] if base.lower().endswith(".zip") else base
    return "".join(c for c in base if c.isprintable())[:100] or "upload"
