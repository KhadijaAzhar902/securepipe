"""Generate large synthetic repositories and time the audit engine.

Usage: python scripts/load_test.py [--commits 2000] [--files 5000]
Uses only fake data (AWS's documented example key) inside a throw-away directory.
"""

from __future__ import annotations

import argparse
import subprocess
import tempfile
import time
from pathlib import Path

from securepipe.engine import run_audit
from securepipe.policy import Policy

FAKE_AWS = "AKIAIOSFODNN7EXAMPLE"  # securepipe:ignore - AWS documented example key


def build_history(repo: Path, commits: int) -> None:
    """Create a repository with many commits via git fast-import (fast, no per-commit process)."""
    repo.mkdir(parents=True, exist_ok=True)
    subprocess.run(["git", "init", "-q", "-b", "main", str(repo)], check=True)
    out: list[str] = []
    for i in range(commits):
        body = f"value_{i} = {i}\n" + (f'KEY = "{FAKE_AWS}"\n' if i == commits // 2 else "")
        msg = f"commit {i}"
        out.append(
            f"commit refs/heads/main\nmark :{i + 1}\n"
            f"committer t <t@example.invalid> {1700000000 + i} +0000\n"
            f"data {len(msg)}\n{msg}\n"
            + (f"from :{i}\n" if i else "")
            + f"M 100644 inline src/mod_{i % 50}.py\ndata {len(body)}\n{body}\n"
        )
    subprocess.run(
        ["git", "-C", str(repo), "fast-import", "--quiet"],
        input="".join(out).encode(),
        check=True,
    )
    subprocess.run(["git", "-C", str(repo), "checkout", "-q", "-f", "main"], check=True)


def build_files(root: Path, files: int) -> None:
    root.mkdir(parents=True, exist_ok=True)
    for i in range(files):
        d = root / f"pkg{i % 40}"
        d.mkdir(exist_ok=True)
        (d / f"f{i}.py").write_text(f"def f{i}():\n    return {i}\n" * 20)
    (root / "Dockerfile").write_text("FROM python:latest\n")
    (root / "requirements.txt").write_text("demo-http-lib==2.3.0\n" * 3)


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--commits", type=int, default=2000)
    ap.add_argument("--files", type=int, default=5000)
    args = ap.parse_args()
    policy = Policy.model_validate({"secrets": {"max_commits": max(args.commits, 5000)}})
    with tempfile.TemporaryDirectory() as tmp:
        t = time.perf_counter()
        build_history(Path(tmp) / "hist", args.commits)
        print(f"built {args.commits}-commit repo in {time.perf_counter() - t:.1f}s")
        t = time.perf_counter()
        rep = run_audit(Path(tmp) / "hist", policy)
        dt = time.perf_counter() - t
        hist = [f for f in rep.findings if f.metadata.get("source") == "history"]
        print(f"history scan: {dt:.2f}s, {args.commits / dt:.0f} commits/s, {len(hist)} secret(s)")
        build_files(Path(tmp) / "files", args.files)
        # First pass reads freshly written files (OS/antivirus bound on some systems); the
        # second pass shows steady-state scanner throughput.
        for label in ("cold", "warm"):
            t = time.perf_counter()
            rep = run_audit(Path(tmp) / "files", policy)
            dt = time.perf_counter() - t
            rate = args.files / dt
            print(
                f"file scan ({label}): {dt:.2f}s for {args.files} files ({rate:.0f} files/s), "
                f"{rep.counts['total']} findings"
            )


if __name__ == "__main__":
    main()
