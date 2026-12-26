"""Load a tool catalog from YAML.

The catalog is data, so operators curate the toolset for an engagement without
editing code. ``load_default_catalog`` reads the catalog bundled with the
package; ``load_catalog`` reads an operator-supplied file.
"""

from __future__ import annotations

from importlib import resources
from pathlib import Path

import yaml

from .registry import Tool, ToolRegistry


class CatalogError(Exception):
    """Raised when a catalog file is missing required fields or malformed."""


def _registry_from_data(data: object, source: str) -> ToolRegistry:
    if not isinstance(data, dict) or "tools" not in data:
        raise CatalogError(f"{source}: expected a mapping with a top-level 'tools' list")
    entries = data["tools"]
    if not isinstance(entries, list) or not entries:
        raise CatalogError(f"{source}: 'tools' must be a non-empty list")

    reg = ToolRegistry()
    seen: set[str] = set()
    for i, entry in enumerate(entries):
        if not isinstance(entry, dict):
            raise CatalogError(f"{source}: tool #{i + 1} is not a mapping")
        missing = [k for k in ("name", "phase", "summary", "template") if k not in entry]
        if missing:
            raise CatalogError(
                f"{source}: tool #{i + 1} is missing fields: {', '.join(missing)}"
            )
        name = str(entry["name"])
        if name in seen:
            raise CatalogError(f"{source}: duplicate tool name {name!r}")
        seen.add(name)
        # Not converted: bool("false") is True and int(True) is 1.
        intensity = entry.get("intensity", 1)
        if type(intensity) is not int:
            raise CatalogError(f"{source}: tool {name!r}: intensity must be a whole number")
        requires_exploitation = entry.get("requires_exploitation", False)
        if not isinstance(requires_exploitation, bool):
            raise CatalogError(
                f"{source}: tool {name!r}: requires_exploitation must be true or false "
                "without quotes"
            )
        web = entry.get("web", False)
        if not isinstance(web, bool):
            raise CatalogError(
                f"{source}: tool {name!r}: web must be true or false without quotes"
            )
        tls = entry.get("tls", False)
        if not isinstance(tls, bool):
            raise CatalogError(
                f"{source}: tool {name!r}: tls must be true or false without quotes"
            )
        try:
            tool = Tool(
                name=name,
                phase=str(entry["phase"]),
                summary=str(entry["summary"]),
                template=str(entry["template"]),
                intensity=intensity,
                requires_exploitation=requires_exploitation,
                targets=str(entry.get("targets", "any")),
                opts=str(entry.get("opts", "")),
                web=web,
                tls=tls,
            )
        except ValueError as exc:
            raise CatalogError(f"{source}: {exc}") from exc
        reg.register(tool)
    return reg


def load_catalog(path: str | Path) -> ToolRegistry:
    """Load a tool catalog from a YAML file on disk."""
    p = Path(path)
    if not p.exists():
        raise CatalogError(f"catalog file not found: {path}")
    try:
        data = yaml.safe_load(p.read_text())
    except yaml.YAMLError as exc:
        raise CatalogError(f"{path}: invalid YAML: {exc}") from exc
    return _registry_from_data(data, str(path))


def load_default_catalog() -> ToolRegistry:
    """Load the catalog bundled with the package (``tools/catalog.yaml``)."""
    text = resources.files(__package__).joinpath("catalog.yaml").read_text()
    return _registry_from_data(yaml.safe_load(text), "bundled catalog.yaml")
