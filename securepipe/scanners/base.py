"""Shared scanner helpers: safe file discovery and the scanner context."""

from __future__ import annotations

import fnmatch
import time
from collections.abc import Callable, Iterator
from dataclasses import dataclass, field
from pathlib import Path

from securepipe.models import Finding, ScannerRun
from securepipe.policy import Policy

SKIP_DIRS = {".git", ".venv", "venv", "node_modules", "__pycache__", ".tox", ".mypy_cache"}
MAX_FILE_BYTES = 2_000_000
MAX_FILES = 20_000


@dataclass
class Context:
    root: Path
    policy: Policy
    files: list[Path] = field(default_factory=list)

    def rel(self, p: Path) -> str:
        return p.relative_to(self.root).as_posix()


def walk(root: Path, ignore: list[str] | None = None) -> list[Path]:
    """List regular files below root, never following symlinks, skipping vendored dirs."""
    out: list[Path] = []
    ignore = ignore or []
    stack = [root]
    while stack and len(out) < MAX_FILES:
        d = stack.pop()
        try:
            entries = sorted(d.iterdir())
        except OSError:
            continue
        for e in entries:
            if e.is_symlink():
                continue
            rel = e.relative_to(root).as_posix()
            if any(fnmatch.fnmatch(rel, g) for g in ignore):
                continue
            if e.is_dir():
                if e.name not in SKIP_DIRS:
                    stack.append(e)
            elif e.is_file():
                out.append(e)
    return sorted(out)


def read_text(path: Path) -> str | None:
    try:
        if path.stat().st_size > MAX_FILE_BYTES:
            return None
        return path.read_bytes().decode("utf-8", errors="replace")
    except OSError:
        return None


def run_scanner(
    name: str, fn: Callable[[], Iterator[Finding]], examined: Callable[[], int]
) -> tuple[ScannerRun, list[Finding]]:
    """Run one scanner; a crash is recorded on the run instead of aborting the audit."""
    start = time.perf_counter()
    run = ScannerRun(name=name)
    found: list[Finding] = []
    try:
        found = list(fn())
    except Exception as exc:  # noqa: BLE001
        run.error = f"{type(exc).__name__}: {exc}"
    run.findings = len(found)
    run.files_examined = examined()
    run.duration_s = round(time.perf_counter() - start, 4)
    return run, found
