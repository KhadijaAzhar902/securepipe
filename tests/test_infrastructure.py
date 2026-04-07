from pathlib import Path

import yaml

from securepipe.policy import Policy
from securepipe.scanners import infrastructure as infra
from securepipe.scanners.base import Context, walk

FIX = Path(__file__).parent / "fixtures"


def test_project_fixture_finds_all_three_kinds():
    root = FIX / "project"
    ctx = Context(root=root, policy=Policy(), files=walk(root))
    ids = {f.rule_id for f in infra.scan(ctx)}
    assert {"SP-K8S-001", "SP-K8S-004", "SP-K8S-006", "SP-K8S-008"} <= ids
    assert {"SP-DC-001", "SP-DC-002", "SP-DC-003", "SP-DC-004", "SP-DC-005", "SP-DC-006"} <= ids
    assert {"SP-TF-001", "SP-TF-002", "SP-TF-003", "SP-TF-004", "SP-TF-005"} <= ids


def test_good_manifest_is_clean():
    doc = yaml.safe_load((FIX / "good-deploy.yaml").read_text())
    assert list(infra.audit_k8s(doc, "x")) == []


def test_non_workload_and_malformed_inputs():
    assert list(infra.audit_k8s({"kind": "ConfigMap"}, "x")) == []
    assert list(infra.audit_k8s({"kind": "Deployment", "spec": "bad"}, "x")) == []
    assert list(infra.audit_compose({"services": "nope"}, "x")) == []
    assert list(infra.audit_compose({"services": {"a": None}}, "x")) == []
    assert list(infra.audit_terraform("", "x")) == []


def test_terraform_line_numbers_and_variable_refs_not_flagged():
    got = list(
        infra.audit_terraform('a = 1\npassword = var.pw\nsecret_key = "abcdefghij"\n', "m.tf")
    )
    assert [(f.rule_id, f.line) for f in got] == [("SP-TF-003", 3)]


def test_broken_yaml_file_is_skipped(tmp_path):
    (tmp_path / "bad.yaml").write_text("kind: [unclosed\n")
    ctx = Context(root=tmp_path, policy=Policy(), files=walk(tmp_path))
    assert list(infra.scan(ctx)) == []
