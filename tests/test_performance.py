import importlib.util
import time
from pathlib import Path

import pytest

from securepipe.engine import run_audit
from securepipe.policy import Policy

spec = importlib.util.spec_from_file_location(
    "load_test", Path(__file__).parents[1] / "scripts" / "load_test.py"
)
lt = importlib.util.module_from_spec(spec)
spec.loader.exec_module(lt)

pytestmark = pytest.mark.slow


def test_large_history_scan_finds_the_buried_secret_quickly(tmp_path):
    repo = tmp_path / "r"
    lt.build_history(repo, 1000)
    start = time.perf_counter()
    rep = run_audit(repo)
    elapsed = time.perf_counter() - start
    hist = [f for f in rep.findings if f.metadata.get("source") == "history"]
    assert [f.rule_id for f in hist] == ["SP-SEC-001"]
    assert lt.FAKE_AWS not in rep.model_dump_json()
    assert elapsed < 30, f"history scan took {elapsed:.1f}s"


def test_history_cap_limits_work(tmp_path):
    repo = tmp_path / "r"
    lt.build_history(repo, 400)
    rep = run_audit(repo, Policy.model_validate({"secrets": {"max_commits": 50}}))
    assert not [f for f in rep.findings if f.metadata.get("source") == "history"]


def test_many_files_scan_is_fast(tmp_path):
    lt.build_files(tmp_path, 1000)
    run_audit(tmp_path)  # warm the OS file cache; first reads can be antivirus-bound
    start = time.perf_counter()
    rep = run_audit(tmp_path)
    assert time.perf_counter() - start < 20
    assert rep.counts["total"] > 0


def test_scanner_cpu_throughput_in_memory():
    from securepipe.scanners.secrets import scan_text

    text = "def f():\n    return 1\n" * 20
    start = time.perf_counter()
    for _ in range(1000):
        list(scan_text(text, 4.2))
    assert time.perf_counter() - start < 5  # > 200 files/s of pure regex work, ~30x headroom


def test_huge_single_file_and_long_lines_are_bounded(tmp_path):
    (tmp_path / "huge.txt").write_text("a" * 1_900_000)
    (tmp_path / "minified.js").write_text("var x=" + "1," * 400_000 + "0;")
    (tmp_path / "skipped.bin").write_bytes(b"\x00" * 3_000_000)
    start = time.perf_counter()
    run_audit(tmp_path)
    assert time.perf_counter() - start < 15
