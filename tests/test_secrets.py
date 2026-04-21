from pathlib import Path

import pytest

from securepipe.policy import Policy
from securepipe.scanners import secrets as sec
from securepipe.scanners.base import Context, walk
from tests.helpers import FAKE_AWS, FAKE_GH, commit, git, make_repo


def ctx(root: Path, **secrets):
    return Context(root=root, policy=Policy(secrets=secrets), files=walk(root))


def test_detects_known_patterns_and_redacts():
    text = f"aws = {FAKE_AWS}\ngh={FAKE_GH}\n-----BEGIN RSA PRIVATE KEY-----\n"
    hits = list(sec.scan_text(text, 3.0))
    assert {h.rule.id for h in hits} == {"SP-SEC-001", "SP-SEC-003", "SP-SEC-002"}
    assert "AKIA…LE (20 chars)" == sec.redact(FAKE_AWS)


def test_placeholders_and_low_entropy_ignored():
    text = (
        'password = "changeme"\napi_key = "${API_KEY}"\n'
        'token = "aaaaaaaaaaaa"\nsecret = "your-secret-here"\n'
    )
    assert list(sec.scan_text(text, 3.0)) == []


def test_generic_assignment_with_high_entropy_detected():
    hits = list(sec.scan_text('db_password = "k8Jx92LmQ7vZpR4w"\n', 3.0))
    assert [h.rule.id for h in hits] == ["SP-SEC-009"]


def test_connection_url_credentials():
    hits = list(sec.scan_text("url = postgres://admin:s3cr3tPass@db.example.invalid/x\n", 3.0))
    assert [h.rule.id for h in hits] == ["SP-SEC-008"]


def test_entropy_bounds():
    assert sec.entropy("") == 0 and sec.entropy("aaaa") == 0 and sec.entropy("abcd") == 2


def test_working_tree_scan_never_leaks_secret_in_output(tmp_path):
    (tmp_path / "cfg.py").write_text(f'KEY = "{FAKE_AWS}"\n')
    found = list(sec.scan(ctx(tmp_path)))
    assert len(found) == 1
    blob = found[0].model_dump_json()
    assert FAKE_AWS not in blob


def test_binary_and_oversized_files_skipped(tmp_path):
    (tmp_path / "b.bin").write_bytes(b"\x00\x01" + FAKE_AWS.encode())
    (tmp_path / "big.txt").write_text(FAKE_AWS + " " + "x" * 2_100_000)
    assert list(sec.scan(ctx(tmp_path))) == []


def test_history_finds_removed_secret_and_flags_head_state(tmp_path):
    repo = make_repo(tmp_path / "r")
    commit(repo, {"app.py": f'KEY = "{FAKE_AWS}"\n'}, "add key")
    commit(
        repo, {"app.py": "KEY = None\n", "other.py": f'T = "{FAKE_GH}"\n'}, "remove key, add token"
    )
    found = {f.rule_id: f for f in sec.scan(ctx(repo))}
    aws = found["SP-SEC-001"]
    assert aws.metadata["source"] == "history" and aws.metadata["present_at_head"] is False
    assert aws.metadata["commit"] and "no longer at HEAD" in aws.description
    assert aws.line == 1 and aws.file == "app.py"
    # still-present token is reported once, from the working tree
    gh = [f for f in sec.scan(ctx(repo)) if f.rule_id == "SP-SEC-003"]
    assert len(gh) == 1 and gh[0].metadata["source"] == "working-tree"
    assert FAKE_AWS not in aws.model_dump_json()


def test_history_disabled_and_max_commits(tmp_path):
    repo = make_repo(tmp_path / "r")
    commit(repo, {"a.py": f'K="{FAKE_AWS}"\n'}, "one")
    commit(repo, {"a.py": "K=1\n"}, "two")
    assert list(sec.scan(ctx(repo, history=False))) == []
    assert list(sec.scan(ctx(repo, max_commits=1))) == []  # only the latest commit is examined


def test_non_git_directory_and_broken_repo(tmp_path):
    (tmp_path / "x.txt").write_text("hi\n")
    assert list(sec.scan(ctx(tmp_path))) == []
    notes = []
    (tmp_path / ".git").mkdir()
    assert list(sec.scan_history(ctx(tmp_path), set(), notes)) == []


def test_history_other_branch_is_covered(tmp_path):
    repo = make_repo(tmp_path / "r")
    commit(repo, {"a.txt": "base\n"}, "base")
    git(repo, "checkout", "-q", "-b", "feature")
    commit(repo, {"f.txt": f"{FAKE_AWS}\n"}, "feature secret")
    git(repo, "checkout", "-q", "main")
    ids = {f.rule_id for f in sec.scan(ctx(repo))}
    assert "SP-SEC-001" in ids


@pytest.mark.parametrize("line", ["x" * 5000, "=" * 3000, "\ufffd" * 100])
def test_pathological_lines_are_fast_and_safe(line):
    assert list(sec.scan_text(line, 3.0)) == []


def test_scanning_a_subdirectory_only_covers_that_subtree(tmp_path):
    repo = make_repo(tmp_path / "r")
    commit(repo, {"top.txt": f"{FAKE_AWS}\n", "sub/in.txt": f"{FAKE_GH}\n"}, "both")
    commit(repo, {"top.txt": "x\n", "sub/in.txt": "y\n"}, "scrub both")
    found = list(sec.scan(ctx(repo / "sub")))
    assert [(f.rule_id, f.file) for f in found] == [("SP-SEC-003", "in.txt")]


def test_inline_ignore_marker_suppresses_only_that_line(tmp_path):
    (tmp_path / "a.py").write_text(f'A = "{FAKE_AWS}"  # securepipe:ignore\nB = "{FAKE_AWS}"\n')
    found = list(sec.scan(ctx(tmp_path, history=False)))
    assert [f.line for f in found] == [2]


def test_missing_git_binary_degrades_gracefully(tmp_path, monkeypatch):
    repo = make_repo(tmp_path / "r")
    commit(repo, {"a.py": f'K="{FAKE_AWS}"\n'}, "one")
    monkeypatch.setattr("securepipe.scanners.secrets.shutil.which", lambda _: None)
    found = list(sec.scan(ctx(repo)))
    assert [f.metadata["source"] for f in found] == ["working-tree"]
