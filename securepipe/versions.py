"""Version comparison for PyPI (PEP 440) and npm (semver subset)."""

from __future__ import annotations

import re

from packaging.version import InvalidVersion, Version

_SEMVER = re.compile(r"^v?(\d+)(?:\.(\d+))?(?:\.(\d+))?(?:-([0-9A-Za-z.-]+))?(?:\+.*)?$")


def parse_pep440(s: str) -> Version | None:
    try:
        return Version(s)
    except InvalidVersion:
        return None


def parse_semver(s: str) -> tuple[tuple[int, int, int], tuple] | None:
    m = _SEMVER.match(s.strip())
    if not m:
        return None
    core = tuple(int(x or 0) for x in m.groups()[:3])
    pre = m.group(4)
    # a release (no prerelease) sorts after any prerelease of the same core
    key = (
        (1,)
        if pre is None
        else (0, *[(0, int(x), "") if x.isdigit() else (1, 0, x) for x in pre.split(".")])
    )
    return core, key  # type: ignore[return-value]


def compare(ecosystem: str, a: str, b: str) -> int | None:
    """Return -1/0/1, or None when either version cannot be parsed."""
    if ecosystem == "npm":
        pa, pb = parse_semver(a), parse_semver(b)
    else:
        pa, pb = parse_pep440(a), parse_pep440(b)
    if pa is None or pb is None:
        return None
    return (pa > pb) - (pa < pb)


def in_range(ecosystem: str, version: str, introduced: str, fixed: str | None) -> bool | None:
    """True if introduced <= version < fixed. None if undeterminable."""
    lo = 0 if introduced in ("0", "", None) else compare(ecosystem, version, introduced)
    if lo is None:
        return None
    if lo < 0:
        return False
    if fixed is None:
        return True
    hi = compare(ecosystem, version, fixed)
    if hi is None:
        return None
    return hi < 0


def normalize_name(ecosystem: str, name: str) -> str:
    if ecosystem == "PyPI":
        return re.sub(r"[-_.]+", "-", name).lower()
    return name.lower()
