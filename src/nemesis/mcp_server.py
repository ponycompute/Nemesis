"""MCP server — drive Nemesis from an MCP client (Claude Code, Codex, …).

This exposes Nemesis over the Model Context Protocol so other agents can run
engagements through it. The guiding rule is that **the MCP path is not a
shortcut around the safety gates**: every tool here goes through the exact same
RoE scope gate, intensity gate, sandbox, and step cap as the CLI. Specifically:

* The server will not start, and the tools refuse, without an operator-approved
  **RoE** (``NEMESIS_ROE`` / ``--roe``). No scope, no actions.
* There is **no "run arbitrary command" tool** — that would sidestep the
  target-extraction scope check. Only high-level, gated operations are exposed.
* ``nemesis_run`` defaults to **dry-run**: a caller must explicitly pass
  ``dry_run=false`` to execute, and even then every command is scope/intensity
  gated and sandboxed exactly as usual.

The tool logic lives in plain ``op_*`` functions so it can be unit-tested
without the ``mcp`` package or a live client; :func:`build_server` is a thin
MCP wrapper over them.
"""

from __future__ import annotations

import os
from dataclasses import dataclass

from .config import Profile, Settings, SettingsError, load_settings
from .graph import Engine
from .roe import RulesOfEngagement, ScopeError
from .tools.catalog import CatalogError, load_catalog, load_default_catalog
from .tools.registry import ToolRegistry


class MCPConfigError(Exception):
    """Raised when the server is asked to run without a valid RoE."""


@dataclass
class NemesisContext:
    """Everything the MCP tools act within: the approved scope and settings."""

    roe: RulesOfEngagement
    settings: Settings
    registry: ToolRegistry

    @classmethod
    def load(
        cls,
        roe_path: str | None = None,
        *,
        profile: Profile | None = None,
        catalog_path: str | None = None,
    ) -> NemesisContext:
        roe_path = roe_path or os.environ.get("NEMESIS_ROE")
        if not roe_path:
            raise MCPConfigError(
                "No RoE provided. Set NEMESIS_ROE=/path/to/roe.yaml (or pass --roe). "
                "Nemesis will not expose any engagement tools without an "
                "operator-approved scope."
            )
        try:
            roe = RulesOfEngagement.from_file(roe_path)
        except (OSError, ScopeError) as exc:
            raise MCPConfigError(f"Could not load RoE from {roe_path!r}: {exc}") from exc
        try:
            settings = load_settings(profile=profile, catalog_path=catalog_path)
        except SettingsError as exc:
            raise MCPConfigError(f"Invalid settings: {exc}") from exc
        try:
            path = settings.catalog_path
            registry = load_catalog(path) if path else load_default_catalog()
        except CatalogError as exc:
            raise MCPConfigError(f"Invalid catalog: {exc}") from exc
        return cls(roe=roe, settings=settings, registry=registry)


# --- plain, testable operations -----------------------------------------

def op_show_roe(ctx: NemesisContext) -> str:
    """Return the approved engagement scope (read-only)."""
    return ctx.roe.summary()


def op_scope_check(ctx: NemesisContext, target: str) -> dict:
    """Return whether a target is within the approved scope (read-only)."""
    return {"target": target, "in_scope": ctx.roe.is_target_in_scope(target)}


def op_list_tools(ctx: NemesisContext) -> list[dict]:
    """List catalog tools permitted under the current RoE (read-only)."""
    permitted = ctx.registry.available(
        ctx.roe.max_intrusiveness, ctx.roe.allow_exploitation
    )
    return [
        {
            "name": t.name,
            "phase": t.phase,
            "intensity": t.intensity,
            "requires_exploitation": t.requires_exploitation,
            "summary": t.summary,
        }
        for t in permitted
    ]


def op_run(ctx: NemesisContext, objective: str, dry_run: bool = True) -> dict:
    """Run a gated engagement for ``objective`` and return the report + summary.

    Every action still passes the RoE scope gate, the intensity gate, the
    sandbox, and the step cap. ``dry_run`` defaults to True; pass False only to
    actually execute (and only against the approved, sandboxed scope). A client
    cannot turn off the operator's own ``NEMESIS_DRY_RUN``.
    """
    dry_run = dry_run or ctx.settings.dry_run
    settings = ctx.settings.model_copy(update={"dry_run": dry_run})
    state = Engine(ctx.roe, settings, ctx.registry).run(objective)
    commands = state.get("commands", [])
    return {
        "dry_run": dry_run,
        "objective": objective,
        "engagement": ctx.roe.engagement,
        "commands_total": len(commands),
        "commands_executed": sum(1 for c in commands if c.executed),
        "commands_blocked": sum(1 for c in commands if not c.allowed),
        "findings": len(state.get("findings", [])),
        "findings_confirmed": sum(
            1 for f in state.get("findings", [])
            if f.evidence and f.evidence.status == "confirmed"
        ),
        "report": state.get("report", ""),
    }


# --- MCP wrapper ---------------------------------------------------------

def build_server(ctx: NemesisContext):
    """Build a FastMCP server exposing the gated tools (requires ``mcp``)."""
    try:
        # mcp >= 2.0 renamed FastMCP to MCPServer; fall back to v1.
        try:
            from mcp.server.mcpserver import MCPServer as _Server
        except ImportError:
            from mcp.server.fastmcp import FastMCP as _Server
    except ImportError as exc:  # pragma: no cover - depends on optional dep
        raise MCPConfigError(
            "The 'mcp' package is required for the MCP server. "
            "Install it with: pip install 'nemesis-redteam[mcp]'"
        ) from exc

    server = _Server("nemesis")

    @server.tool()
    def nemesis_show_roe() -> str:
        """Show the operator-approved Rules of Engagement for this server."""
        return op_show_roe(ctx)

    @server.tool()
    def nemesis_scope_check(target: str) -> dict:
        """Check whether a host/IP/URL is within the approved scope."""
        return op_scope_check(ctx, target)

    @server.tool()
    def nemesis_list_tools() -> list[dict]:
        """List the tools permitted under the current RoE, with intensity grades."""
        return op_list_tools(ctx)

    @server.tool()
    def nemesis_run(objective: str, dry_run: bool = True) -> dict:
        """Run a scope-gated engagement. Defaults to dry-run (nothing executes).

        Pass dry_run=false to actually execute; all actions remain gated by the
        RoE scope/intensity checks and confined to the sandbox.
        """
        return op_run(ctx, objective, dry_run=dry_run)

    return server


def main() -> None:
    """Console/CLI entry point: load the RoE and serve over stdio."""
    ctx = NemesisContext.load()  # reads NEMESIS_ROE; raises if absent/invalid
    build_server(ctx).run()


if __name__ == "__main__":  # pragma: no cover
    main()
