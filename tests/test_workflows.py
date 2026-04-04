from pathlib import Path

from securepipe.scanners.workflows import audit, is_workflow

FIX = Path(__file__).parent / "fixtures"


def rules(text):
    return [f.rule_id for f in audit(text, ".github/workflows/x.yml")]


def test_bad_workflow_rules():
    got = set(rules((FIX / "project/.github/workflows/ci.yml").read_text()))
    assert {
        "SP-GHA-001",
        "SP-GHA-002",
        "SP-GHA-003",
        "SP-GHA-005",
        "SP-GHA-006",
        "SP-GHA-007",
    } <= got


def test_good_workflow_clean():
    assert rules((FIX / "good-workflow.yml").read_text()) == []


def test_unpinned_first_party_is_lower_severity():
    f = list(
        audit(
            "on: push\npermissions: {}\njobs:\n j:\n  steps:\n   - uses: actions/checkout@v4\n", "w"
        )
    )
    assert f[0].severity.value == "low"


def test_invalid_and_non_mapping_yaml():
    assert rules("a: [unclosed") == ["SP-GHA-000"]
    assert rules("- just\n- a list\n") == []
    assert rules("") == []
    assert rules("jobs: 5\n") == ["SP-GHA-003"]


def test_write_all_permissions():
    assert "SP-GHA-004" in rules("on: push\npermissions: write-all\njobs: {}\n")


def test_is_workflow_path():
    assert is_workflow(".github/workflows/a.yml") and not is_workflow("a.yml")
