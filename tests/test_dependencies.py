from pathlib import Path

import httpx
import pytest

from securepipe.policy import Policy, parse_policy
from securepipe.scanners import dependencies as deps
from securepipe.scanners.base import Context, walk
from securepipe.scanners.manifests import (
    Component,
    parse_manifest,
    parse_package_json,
    parse_package_lock,
    parse_pyproject,
    parse_requirements,
)
from securepipe.versions import compare, in_range

ROOT = Path(__file__).parent / "fixtures" / "project"


def ctx(policy=None):
    return Context(root=ROOT, policy=policy or Policy(), files=walk(ROOT))


def test_requirements_parsing_handles_comments_names_and_ranges():
    comps = parse_requirements((ROOT / "requirements.txt").read_text(), "requirements.txt")
    by = {c.name: c for c in comps}
    assert by["demo-http-lib"].version == "2.3.0"
    assert by["demo_yaml_parser"].version == "1.5.0"
    assert by["demo-template-engine"].version is None  # a range, not a pin
    assert len(comps) == 4


def test_pyproject_and_extras_marked_dev():
    text = (
        '[project]\nname="x"\ndependencies=["a==1.0"]\n'
        '[project.optional-dependencies]\ndev=["b==2.0"]\n'
    )
    comps = {c.name: c for c in parse_pyproject(text, "pyproject.toml")}
    assert not comps["a"].dev and comps["b"].dev


@pytest.mark.parametrize("bad", ["", "{", "[]", "null", "\x00"])
def test_malformed_manifests_do_not_raise(bad):
    assert parse_package_json(bad, "p") == []
    assert parse_package_lock(bad, "p") == []
    assert parse_pyproject(bad, "p") == []
    assert isinstance(parse_requirements(bad, "p"), list)
    assert parse_manifest("README.md", bad, "p") == []


def test_deeply_nested_json_is_survivable():
    assert parse_package_json("[" * 100000, "p") == []


def test_versions():
    assert compare("PyPI", "1.10", "1.9") == 1
    assert compare("PyPI", "2.0rc1", "2.0") == -1
    assert compare("npm", "1.0.0-beta.2", "1.0.0") == -1
    assert compare("npm", "1.0.0-beta.2", "1.0.0-beta.10") == -1
    assert compare("PyPI", "not a version", "1.0") is None
    assert in_range("PyPI", "2.3.0", "0", "2.4.0") is True
    assert in_range("PyPI", "2.4.0", "0", "2.4.0") is False
    assert in_range("PyPI", "0.9", "1.0", "2.0") is False
    assert in_range("PyPI", "zzz", "0", "2.0") is None


def test_scan_fixture_matches_expected_advisories():
    got = {(f.rule_id, f.file): f for f in deps.scan(ctx())}
    assert ("SP-DEMO-0001", "requirements.txt") in got
    assert ("SP-DEMO-0002", "requirements.txt") in got
    assert ("SP-DEMO-0003", "requirements.txt") not in got  # unpinned range: not matched
    assert got[("SP-DEMO-0001", "requirements.txt")].severity.value == "critical"
    assert got[("SP-DEMO-0002", "requirements.txt")].severity.value == "high"
    # lockfile pins 4.16.0 (vulnerable) and 1.3.1 (fixed)
    assert ("SP-DEMO-0005", "package-lock.json") in got
    assert ("SP-DEMO-0004", "package-lock.json") not in got
    assert ("SP-DEMO-0004", "package.json") in got
    assert got[("SP-DEMO-0001", "requirements.txt")].metadata["fixed"] == "2.4.0"


def test_ignore_vulns_and_dev_filter():
    p = parse_policy("dependencies: {ignore_vulns: [SP-DEMO-0001], include_dev: false}")
    ids = {f.rule_id for f in deps.scan(ctx(p))}
    assert "SP-DEMO-0001" not in ids


def test_extra_advisory_file(tmp_path):
    f = tmp_path / "a.json"
    f.write_text(
        '{"advisories":[{"id":"X-1","ecosystem":"PyPI","package":"safe-package",'
        '"summary":"s","severity":"low","ranges":[{"introduced":"0","fixed":"2"}]}]}'
    )
    p = Policy(dependencies={"advisory_files": [str(f)]})
    got = {x.rule_id: x for x in deps.scan(ctx(p))}
    assert got["X-1"].severity.value == "low"


def test_osv_online_with_mock_transport_and_failure():
    def handler(request):
        return httpx.Response(
            200,
            json={
                "vulns": [
                    {
                        "id": "OSV-MOCK-1",
                        "summary": "mock",
                        "database_specific": {"severity": "HIGH"},
                    }
                ]
            },
        )

    p = Policy(dependencies={"osv_online": True})
    comps = [Component("PyPI", "safe-package", "1.0.0", "", "requirements.txt")]
    with httpx.Client(transport=httpx.MockTransport(handler)) as c:
        got = list(deps.scan(ctx(p), components=comps, osv_client=c))
    assert [f.rule_id for f in got] == ["OSV-MOCK-1"] and got[0].severity.value == "high"

    notes = []

    def boom(request):
        raise httpx.ConnectError("down")

    with httpx.Client(transport=httpx.MockTransport(boom)) as c:
        assert list(deps.scan(ctx(p), components=comps, osv_client=c, notes=notes.append)) == []
    assert "OSV lookup failed" in notes[0]
