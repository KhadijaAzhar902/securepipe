from pathlib import Path

from securepipe.scanners.dockerfile import audit, logical_lines

FIX = Path(__file__).parent / "fixtures"


def rules(text):
    return {f.rule_id for f in audit(text, "Dockerfile")}


def test_bad_dockerfile_hits_expected_rules():
    got = rules((FIX / "project" / "Dockerfile").read_text())
    assert {
        "SP-DF-001",
        "SP-DF-002",
        "SP-DF-004",
        "SP-DF-005",
        "SP-DF-006",
        "SP-DF-007",
        "SP-DF-008",
        "SP-DF-010",
        "SP-DF-014",
        "SP-DF-015",
    } <= got


def test_good_dockerfile_is_clean():
    assert rules((FIX / "Dockerfile.good").read_text()) == set()


def test_continuations_and_comments():
    lines = logical_lines("# c\nRUN a \\\n  && b\n\nUSER x\n")
    assert lines == [(2, "RUN a  && b"), (5, "USER x")]


def test_non_dockerfile_text_yields_nothing():
    assert rules("hello world\n") == set()
    assert rules("") == set()


def test_env_reference_not_flagged_and_scratch_ok():
    assert "SP-DF-005" not in rules("FROM scratch\nENV TOKEN=$TOKEN\nUSER 1000\nHEALTHCHECK NONE\n")
    assert "SP-DF-001" not in rules("FROM scratch\nUSER 1000\n")


def test_root_user_explicit():
    assert "SP-DF-002" in rules("FROM alpine:3.19\nUSER root\n")


def test_binary_garbage_does_not_crash():
    assert isinstance(rules("FROM \x00\x01\nRUN \udcff\n"), set)


def test_dockerfile_name_matching():
    from securepipe.scanners.dockerfile import is_dockerfile

    for yes in ("Dockerfile", "dockerfile", "Dockerfile.dev", "api.dockerfile", "Dockerfile.prod"):
        assert is_dockerfile(yes), yes
    for no in ("dockerfile.py", "Dockerfile.md", "dockerfile.js", "README", "docker-compose.yml"):
        assert not is_dockerfile(no), no
