import json
from pathlib import Path

import pytest

from securepipe.cli import main

PROJECT = str(Path(__file__).parent / "fixtures" / "project")


def run(capsys, *argv):
    code = main(list(argv))
    out = capsys.readouterr()
    return code, out.out, out.err


def test_scan_text_fails_gate_with_exit_1(capsys):
    code, out, _ = run(capsys, "scan", PROJECT)
    assert (
        code == 1 and "Gate: FAILED" in out and "SP-DF-001" in out and "Top recommendations" in out
    )


def test_fail_on_critical_still_fails_but_info_passes_clean_dir(capsys, tmp_path):
    assert run(capsys, "scan", str(tmp_path))[0] == 0
    code, out, _ = run(capsys, "scan", str(tmp_path), "--fail-on", "info")
    assert code == 0 and "PASSED" in out


def test_threshold_override_changes_exit_code(capsys, tmp_path):
    (tmp_path / "Dockerfile").write_text("FROM alpine:latest\nUSER app\nHEALTHCHECK NONE\n")
    assert run(capsys, "scan", str(tmp_path))[0] == 0  # medium finding, default threshold high
    assert run(capsys, "scan", str(tmp_path), "--fail-on", "medium")[0] == 1
    assert run(capsys, "scan", str(tmp_path), "--min-score", "99")[0] == 1


def test_json_stdout_and_file_outputs(capsys, tmp_path):
    code, out, _ = run(capsys, "scan", PROJECT, "--format", "json")
    assert code == 1 and json.loads(out)["counts"]["total"] > 0
    sarif = tmp_path / "r.sarif"
    sbom = tmp_path / "sbom.json"
    code, _, err = run(
        capsys, "scan", PROJECT, "--format", "sarif", "-o", str(sarif), "--sbom-out", str(sbom)
    )
    assert code == 1 and "wrote sarif" in err
    assert json.loads(sarif.read_text())["version"] == "2.1.0"
    assert json.loads(sbom.read_text())["bomFormat"] == "CycloneDX"
    html = tmp_path / "r.html"
    run(capsys, "scan", PROJECT, "--format", "html", "-o", str(html))
    assert html.read_text().startswith("<!DOCTYPE html>")


def test_baseline_regression_flow(capsys, tmp_path):
    proj = tmp_path / "p"
    proj.mkdir()
    base = tmp_path / "base.json"
    run(capsys, "scan", str(proj), "--format", "json", "-o", str(base))
    (proj / "Dockerfile").write_text("FROM alpine:latest\nUSER app\nHEALTHCHECK NONE\n")
    code, out, _ = run(capsys, "scan", str(proj), "--baseline", str(base), "--fail-on-regression")
    assert code == 1 and "1 new" in out and "new finding" in out


@pytest.mark.parametrize(
    "argv",
    [
        ["scan", "/definitely/not/here"],
        ["scan", PROJECT, "--policy", "/no/such/policy.yml"],
        ["scan", PROJECT, "--baseline", "/no/such/base.json"],
    ],
)
def test_errors_exit_2(capsys, argv):
    code, _, err = run(capsys, *argv)
    assert code == 2 and err.startswith("error:")


def test_bad_policy_and_bad_baseline_content(capsys, tmp_path):
    pol = tmp_path / "p.yml"
    pol.write_text("fail_on: scary\n")
    assert run(capsys, "scan", PROJECT, "--policy", str(pol))[0] == 2
    bad = tmp_path / "b.json"
    bad.write_text("{not json")
    assert run(capsys, "scan", PROJECT, "--baseline", str(bad))[0] == 2


def test_policy_file_is_honoured(capsys, tmp_path):
    pol = tmp_path / "p.yml"
    pol.write_text(
        "scanners: {dependencies: false, secrets: false, dockerfile: false, "
        "workflows: false, infrastructure: false}\n"
    )
    code, out, _ = run(capsys, "scan", PROJECT, "--policy", str(pol))
    assert code == 0 and "Risk score: 100" in out


def test_policy_init_roundtrips_through_validate(capsys, tmp_path):
    _, out, _ = run(capsys, "policy", "init")
    f = tmp_path / "pol.yml"
    f.write_text(out)
    code, msg, _ = run(capsys, "policy", "validate", str(f))
    assert code == 0 and "policy OK" in msg


def test_sbom_command(capsys):
    code, out, _ = run(capsys, "sbom", PROJECT)
    names = {c["name"] for c in json.loads(out)["components"]}
    assert code == 0 and "demo-http-lib" in names


def test_history_command(capsys, tmp_path):
    url = f"sqlite:///{(tmp_path / 'h.db').as_posix()}"
    assert "no scans" in run(capsys, "history", "--db", url)[1]


def test_missing_subcommand_and_validate_without_file(capsys):
    with pytest.raises(SystemExit) as e:
        main([])
    assert e.value.code == 2
    with pytest.raises(SystemExit):
        main(["policy", "validate"])
