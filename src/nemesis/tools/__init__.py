"""Execution tools for Nemesis agents.

All real-world actions go through this package so that scope enforcement and
auditing happen in exactly one place.
"""

from .catalog import CatalogError, load_catalog, load_default_catalog
from .registry import Tool, ToolRegistry, default_registry
from .sandbox import Sandbox, SandboxResult

__all__ = [
    "Sandbox",
    "SandboxResult",
    "ToolRegistry",
    "Tool",
    "default_registry",
    "load_catalog",
    "load_default_catalog",
    "CatalogError",
]
