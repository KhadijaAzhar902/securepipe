"""CycloneDX 1.5 SBOM generation (JSON)."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime
from typing import Any
from urllib.parse import quote

from securepipe import __version__
from securepipe.scanners.manifests import Component
from securepipe.versions import normalize_name


def purl(c: Component) -> str:
    name = normalize_name(c.ecosystem, c.name)
    if c.ecosystem == "npm":
        ns = ""
        if name.startswith("@") and "/" in name:
            ns, name = name.split("/", 1)
            ns = quote(ns) + "/"
        base = f"pkg:npm/{ns}{quote(name)}"
    else:
        base = f"pkg:pypi/{quote(name)}"
    return base + (f"@{quote(c.version)}" if c.version else "")


def build(components: list[Component], target: str, serial: str | None = None) -> dict[str, Any]:
    seen: set[str] = set()
    comps: list[dict[str, Any]] = []
    for c in sorted(components, key=lambda c: (c.ecosystem, c.name.lower(), c.version or "")):
        ref = purl(c) if c.version else f"{purl(c)}?range={quote(c.spec or '*')}"
        if ref in seen:
            continue
        seen.add(ref)
        entry: dict[str, Any] = {
            "type": "library",
            "bom-ref": ref,
            "name": c.name,
            "properties": [
                {"name": "securepipe:source", "value": c.source},
                {"name": "securepipe:scope", "value": "dev" if c.dev else "runtime"},
            ],
        }
        if c.version:
            entry["version"] = c.version
            entry["purl"] = purl(c)
        else:
            entry["properties"].append({"name": "securepipe:version-range", "value": c.spec or "*"})
        entry["scope"] = "optional" if c.dev else "required"
        comps.append(entry)
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "serialNumber": f"urn:uuid:{serial or uuid.uuid4()}",
        "version": 1,
        "metadata": {
            "timestamp": datetime.now(UTC).isoformat(timespec="seconds"),
            "tools": {
                "components": [
                    {"type": "application", "name": "securepipe", "version": __version__}
                ]
            },
            "component": {"type": "application", "name": target, "bom-ref": "root"},
        },
        "components": comps,
    }
