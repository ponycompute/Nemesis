"""Command-line interface.

    nemesis scope show   --roe roe.yaml
    nemesis scope check  --roe roe.yaml example.com
    nemesis run          --roe roe.yaml --objective "Map the web tier" [--dry-run]
    nemesis export       report.json report.html timeline.csv

The CLI will not run an engagement until a valid RoE file is provided and,
unless ``--yes`` is passed, the operator confirms the scope interactively.
"""

from __future__ import annotations

import pathlib

import typer
from rich.console import Console
from rich.markup import escape
from rich.panel import Panel
from rich.table import Table

from .config import Profile, SettingsError, load_settings
from .export import EngagementRecord, ExportError, renderer_for
from .graph import Engine
from .roe import RulesOfEngagement, ScopeError
from .tools.catalog import CatalogError, load_catalog, load_default_catalog

app = typer.Typer(add_completion=False, help="Nemesis — authorized red-team agent framework.")
scope_app = typer.Typer(help="Inspect and validate the engagement scope.")
app.add_typer(scope_app, name="scope")
console = Console()


def _load_roe(path: str) -> RulesOfEngagement:
    p = pathlib.Path(path)
    if not p.exists():
        console.print(f"[red]RoE file not found:[/red] {path}")
        raise typer.Exit(2)
    try:
        return RulesOfEngagement.from_file(p)
    except ScopeError as exc:
        console.print(f"[red]Invalid RoE:[/red] {exc}")
        raise typer.Exit(2) from exc


@scope_app.command("show")
def scope_show(roe: str = typer.Option(..., help="Path to the RoE YAML file.")):
    """Print the approved engagement scope."""
    console.print(Panel(_load_roe(roe).summary(), title="Rules of Engagement"))


@scope_app.command("check")
def scope_check(
    target: str = typer.Argument(..., help="Host/IP/URL to test against the scope."),
    roe: str = typer.Option(..., help="Path to the RoE YAML file."),
):
    """Check whether a single target is in scope."""
    r = _load_roe(roe)
    ok = r.is_target_in_scope(target)
    console.print(f"{target}: " + ("[green]IN SCOPE[/green]" if ok else "[red]OUT OF SCOPE[/red]"))
    raise typer.Exit(0 if ok else 1)


@app.command("run")
def run(
    objective: str = typer.Option(..., help="What the engagement should accomplish."),
    roe: str = typer.Option(..., help="Path to the RoE YAML file."),
    profile: Profile = typer.Option(Profile.ECO, help="Model profile."),
    planner: str = typer.Option(
        "sequential", help="Routing strategy: 'sequential' or 'model' (LLM-driven)."
    ),
    catalog: str = typer.Option(
        None, help="Path to a custom tool catalog (YAML). Defaults to the bundled one."
    ),
    dry_run: bool = typer.Option(False, "--dry-run", help="Validate and log; never execute."),
    yes: bool = typer.Option(False, "--yes", help="Skip the interactive scope confirmation."),
    out: str = typer.Option(
        "report.md", help="Where to write the report. The full record goes next to it as .json."
    ),
):
    """Run an autonomous engagement within the approved scope."""
    r = _load_roe(roe)
    console.print(Panel(r.summary(), title="Rules of Engagement"))

    if not yes:
        confirmed = typer.confirm(
            "I confirm I am authorized to test the scope above and accept the RoE",
            default=False,
        )
        if not confirmed:
            console.print("[yellow]Aborted: operator did not confirm authorization.[/yellow]")
            raise typer.Exit(1)

    # Check the paths now: an engagement cannot be repeated to recover a lost result.
    out_path = pathlib.Path(out)
    record_path = out_path.with_suffix(".json")
    if out_path.suffix.lower() == ".json":
        console.print("[red]Invalid --out:[/red] .json is used for the full record; use .md")
        raise typer.Exit(2)
    if out_path.is_dir() or not out_path.parent.is_dir():
        console.print(f"[red]Invalid --out:[/red] cannot write a file at {out}")
        raise typer.Exit(2)

    if planner not in ("sequential", "model"):
        console.print(f"[red]Invalid --planner:[/red] {planner} (use 'sequential' or 'model')")
        raise typer.Exit(2)
    if catalog:
        try:  # validate early so a bad catalog fails before the run starts
            load_catalog(catalog)
        except CatalogError as exc:
            console.print(f"[red]Invalid catalog:[/red] {exc}")
            raise typer.Exit(2) from exc
    try:
        settings = load_settings(
            profile=profile, dry_run=dry_run, planner=planner, catalog_path=catalog
        )
    except SettingsError as exc:
        console.print(f"[red]Invalid settings:[/red] {escape(str(exc))}")
        raise typer.Exit(2) from exc
    if dry_run:
        console.print("[cyan]Dry-run: commands will be logged, not executed.[/cyan]")
    elif settings.api_base:
        console.print(f"Model calls go to {settings.api_base} ({settings.model}).", markup=False)

    engine = Engine(r, settings)
    state = engine.run(objective)

    report = state.get("report", "(no report produced)")
    EngagementRecord.from_state(state, r, settings).save(record_path)
    out_path.write_text(report, encoding="utf-8")
    console.print(f"\n[green]Engagement complete.[/green] Report written to [bold]{out}[/bold].")
    console.print(
        f"Full record: [bold]{record_path}[/bold]. "
        "Use 'nemesis export' to make an HTML report or a CSV timeline from it."
    )

    cmds = state.get("commands", [])
    blocked = [c for c in cmds if not c.allowed]
    console.print(f"Commands: {len(cmds)} total, {len(blocked)} blocked by the RoE.")


@app.command("export")
def export(
    record: str = typer.Argument(..., help="Engagement record (.json) saved by 'nemesis run'."),
    outputs: list[str] = typer.Argument(
        ..., help="Files to write: .html for the report, .csv for the attack timeline."
    ),
):
    """Export a saved engagement to files to share. Runs nothing."""
    try:
        renderers = [(path, renderer_for(path)) for path in outputs]
        loaded = EngagementRecord.load(record)
        for path, render in renderers:
            pathlib.Path(path).write_text(render(loaded), encoding="utf-8")
            console.print(f"[green]Wrote[/green] [bold]{path}[/bold]")
    except (ExportError, OSError) as exc:
        console.print(f"[red]Export failed:[/red] {exc}")
        raise typer.Exit(2) from exc


@app.command("tools")
def tools(
    catalog: str = typer.Option(None, help="Path to a tool catalog (YAML); default is bundled."),
    roe: str = typer.Option(
        None, help="Optional RoE file: show only tools permitted under it."
    ),
):
    """List the tool catalog with intensity grades."""
    try:
        reg = load_catalog(catalog) if catalog else load_default_catalog()
    except CatalogError as exc:
        console.print(f"[red]Invalid catalog:[/red] {exc}")
        raise typer.Exit(2) from exc

    if roe:
        r = _load_roe(roe)
        entries = reg.available(r.max_intrusiveness, r.allow_exploitation)
        title = f"Tools permitted under RoE (max_intrusiveness={r.max_intrusiveness})"
    else:
        entries = reg.all()
        title = "Tool catalog (all)"

    table = Table(title=title)
    table.add_column("Tool")
    table.add_column("Phase")
    table.add_column("Intensity", justify="center")
    table.add_column("Exploit?", justify="center")
    table.add_column("Summary")
    for t in entries:
        table.add_row(
            t.name, t.phase, str(t.intensity),
            "yes" if t.requires_exploitation else "no", t.summary,
        )
    console.print(table)


mcp_app = typer.Typer(help="Run Nemesis as an MCP server for MCP clients.")
app.add_typer(mcp_app, name="mcp")


@mcp_app.command("serve")
def mcp_serve(
    roe: str = typer.Option(..., help="Path to the RoE YAML file (required)."),
    profile: Profile = typer.Option(Profile.ECO, help="Model profile."),
    catalog: str = typer.Option(None, help="Path to a custom tool catalog (YAML)."),
):
    """Serve Nemesis over MCP (stdio). All tools stay scope/intensity gated."""
    from .mcp_server import MCPConfigError, NemesisContext, build_server

    r = _load_roe(roe)  # validate the RoE up front with a clear error
    console.print(Panel(r.summary(), title="Rules of Engagement"))
    try:
        ctx = NemesisContext.load(roe_path=roe, profile=profile, catalog_path=catalog)
        server = build_server(ctx)
    except MCPConfigError as exc:
        console.print(f"[red]{exc}[/red]")
        raise typer.Exit(2) from exc
    console.print("[cyan]Nemesis MCP server running (stdio). Ctrl-C to stop.[/cyan]")
    server.run()


@app.command("version")
def version():
    from . import __version__
    console.print(f"nemesis {__version__}")


if __name__ == "__main__":
    app()
