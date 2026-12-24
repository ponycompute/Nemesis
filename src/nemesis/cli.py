"""Command-line interface.

    nemesis scope show   --roe roe.yaml
    nemesis scope check  --roe roe.yaml example.com
    nemesis run          --roe roe.yaml --objective "Map the web tier" [--dry-run]

The CLI will not run an engagement until a valid RoE file is provided and,
unless ``--yes`` is passed, the operator confirms the scope interactively.
"""

from __future__ import annotations

import pathlib

import typer
from rich.console import Console
from rich.panel import Panel

from .config import Profile, load_settings
from .graph import Engine
from .roe import RulesOfEngagement, ScopeError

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
    dry_run: bool = typer.Option(False, "--dry-run", help="Validate and log; never execute."),
    yes: bool = typer.Option(False, "--yes", help="Skip the interactive scope confirmation."),
    out: str = typer.Option("report.md", help="Where to write the engagement report."),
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

    if planner not in ("sequential", "model"):
        console.print(f"[red]Invalid --planner:[/red] {planner} (use 'sequential' or 'model')")
        raise typer.Exit(2)
    settings = load_settings(profile=profile, dry_run=dry_run, planner=planner)
    if dry_run:
        console.print("[cyan]Dry-run: commands will be logged, not executed.[/cyan]")

    engine = Engine(r, settings)
    state = engine.run(objective)

    report = state.get("report", "(no report produced)")
    pathlib.Path(out).write_text(report)
    console.print(f"\n[green]Engagement complete.[/green] Report written to [bold]{out}[/bold].")

    cmds = state.get("commands", [])
    blocked = [c for c in cmds if not c.allowed]
    console.print(f"Commands: {len(cmds)} total, {len(blocked)} blocked (out of scope).")


@app.command("version")
def version():
    from . import __version__
    console.print(f"nemesis {__version__}")


if __name__ == "__main__":
    app()
