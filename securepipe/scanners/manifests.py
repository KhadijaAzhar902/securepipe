"""Parsers that extract (ecosystem, name, version) components from dependency manifests."""

from __future__ import annotations

import json
import re
import tomllib
from dataclasses import dataclass

from packaging.requirements import InvalidRequirement, Requirement


@dataclass(frozen=True)
class Component:
    ecosystem: str
    name: str
    version: str | None  # exact resolved version, or None when only a range is known
    spec: str = ""
    source: str = ""
    dev: bool = False


def parse_requirements(text: str, source: str) -> list[Component]:
    out: list[Component] = []
    for raw in text.splitlines():
        line = raw.split(" #")[0].strip()
        if not line or line.startswith(("#", "-", "git+", "http")):
            continue
        try:
            r = Requirement(line)
        except InvalidRequirement:
            continue
        pins = [
            s.version for s in r.specifier if s.operator in ("==", "===") and "*" not in s.version
        ]
        out.append(Component("PyPI", r.name, pins[0] if pins else None, str(r.specifier), source))
    return out


def parse_pyproject(text: str, source: str) -> list[Component]:
    try:
        data = tomllib.loads(text)
    except tomllib.TOMLDecodeError:
        return []
    project = data.get("project") or {}
    out: list[Component] = []
    for dev, items in (
        (False, project.get("dependencies") or []),
        *[(True, v) for v in (project.get("optional-dependencies") or {}).values()],
    ):
        if isinstance(items, list):
            out += [
                Component(c.ecosystem, c.name, c.version, c.spec, source, dev)
                for c in parse_requirements("\n".join(str(i) for i in items), source)
            ]
    return out


def parse_package_json(text: str, source: str) -> list[Component]:
    try:
        data = json.loads(text)
    except (json.JSONDecodeError, RecursionError):
        return []
    if not isinstance(data, dict):
        return []
    out: list[Component] = []
    for key, dev in (("dependencies", False), ("devDependencies", True)):
        deps = data.get(key)
        if isinstance(deps, dict):
            for name, spec in deps.items():
                spec = str(spec)
                exact = spec if re.fullmatch(r"v?\d+\.\d+\.\d+([-+][\w.]+)?", spec) else None
                out.append(Component("npm", str(name), exact, spec, source, dev))
    return out


def parse_package_lock(text: str, source: str) -> list[Component]:
    try:
        data = json.loads(text)
    except (json.JSONDecodeError, RecursionError):
        return []
    if not isinstance(data, dict):
        return []
    out: list[Component] = []
    pk = data.get("packages")
    if isinstance(pk, dict):
        for path, meta in pk.items():
            if not path or not isinstance(meta, dict) or "node_modules/" not in path:
                continue
            name = path.rsplit("node_modules/", 1)[1]
            if meta.get("version"):
                out.append(
                    Component("npm", name, str(meta["version"]), "", source, bool(meta.get("dev")))
                )
    elif isinstance(data.get("dependencies"), dict):  # lockfile v1
        for name, meta in data["dependencies"].items():
            if isinstance(meta, dict) and meta.get("version"):
                out.append(
                    Component("npm", name, str(meta["version"]), "", source, bool(meta.get("dev")))
                )
    return out


def parse_manifest(filename: str, text: str, source: str) -> list[Component]:
    n = filename.lower()
    if n.startswith("requirements") and n.endswith(".txt"):
        return parse_requirements(text, source)
    if n == "pyproject.toml":
        return parse_pyproject(text, source)
    if n == "package.json":
        return parse_package_json(text, source)
    if n == "package-lock.json":
        return parse_package_lock(text, source)
    return []


def is_manifest(filename: str) -> bool:
    n = filename.lower()
    return (n.startswith("requirements") and n.endswith(".txt")) or n in (
        "pyproject.toml",
        "package.json",
        "package-lock.json",
    )
