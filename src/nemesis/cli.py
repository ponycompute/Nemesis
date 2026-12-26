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
import sys
import webbrowser

import typer
from rich.console import Console
from rich.markup import escape
from rich.panel import Panel
from rich.table import Table

from . import chatgpt
from .benchmark import (
    BenchmarkError,
    load_benchmarks,
    parse_range,
    run_suite,
    select_benchmarks,
)
from .config import Profile, Settings, SettingsError, load_settings
from .export import EngagementRecord, ExportError, renderer_for
from .graph import Engine
from .roe import RulesOfEngagement, ScopeError
from .session import PROTOCOL, JsonSession, Session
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


def _load_settings(**overrides) -> Settings:
    try:
        return load_settings(**overrides)
    except SettingsError as exc:
        console.print(f"[red]Invalid settings:[/red] {escape(str(exc))}")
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
    profile: Profile | None = typer.Option(
        None, help="Model profile. Default: NEMESIS_PROFILE, else eco."
    ),
    planner: str | None = typer.Option(
        None, help="Routing strategy: 'sequential' or 'model' (LLM-driven). "
                   "Default: NEMESIS_PLANNER, else sequential."
    ),
    catalog: str | None = typer.Option(
        None, help="Path to a custom tool catalog (YAML). "
                   "Default: NEMESIS_CATALOG_PATH, else the bundled one."
    ),
    attack: bool = typer.Option(
        False, "--attack",
        help="Enable opt-in attack mode: free shell + web attack loop + verification. "
             "Requires an RoE with allow_exploitation: true and max_intrusiveness >= 4.",
    ),
    dry_run: bool = typer.Option(False, "--dry-run", help="Validate and log; never execute."),
    yes: bool = typer.Option(False, "--yes", help="Skip the interactive scope confirmation."),
    out: str = typer.Option(
        "report.md", help="Where to write the report. The full record goes next to it as .json."
    ),
    events: bool = typer.Option(
        False, "--events",
        help="For user interfaces: report progress and take input as JSON lines (nemesis.session).",
    ),
):
    """Run an autonomous engagement within the approved scope."""
    session: Session | None = None
    if events:
        session = JsonSession(sys.stdin, sys.stdout, assume_yes=yes)
        sys.stdout = sys.stderr  # whatever else prints must not end up among the events
    r = _load_roe(roe)
    console.print(Panel(r.summary(), title="Rules of Engagement"))
    if planner not in (None, "sequential", "model"):
        console.print(f"[red]Invalid --planner:[/red] {planner} (use 'sequential' or 'model')")
        raise typer.Exit(2)
    # A flag that was not given must not hide its environment variable.
    settings = _load_settings(
        profile=profile, dry_run=dry_run or None, planner=planner, catalog_path=catalog,
        attack_mode=attack or None,
    )
    if settings.attack_mode and not (r.allow_exploitation and r.max_intrusiveness >= 4):
        console.print(
            "[red]Invalid attack mode:[/red] requires allow_exploitation: true "
            "and max_intrusiveness >= 4 in the RoE."
        )
        raise typer.Exit(2)

    # Check the paths now: an engagement cannot be repeated to recover a lost result.
    out_path = pathlib.Path(out)
    record_path = out_path.with_suffix(".json")
    if out_path.suffix.lower() == ".json":
        console.print("[red]Invalid --out:[/red] .json is used for the full record; use .md")
        raise typer.Exit(2)
    if out_path.is_dir() or not out_path.parent.is_dir():
        console.print(f"[red]Invalid --out:[/red] cannot write a file at {out}")
        raise typer.Exit(2)

    if settings.catalog_path:
        try:  # validate early so a bad catalog fails before the run starts
            load_catalog(settings.catalog_path)
        except CatalogError as exc:
            console.print(f"[red]Invalid catalog:[/red] {exc}")
            raise typer.Exit(2) from exc
    if settings.attack_mode:
        console.print(
            "[cyan]Attack mode:[/cyan] free shell inside the sandbox, confined by the "
            "whole-scope egress firewall."
        )
    if settings.dry_run:
        console.print("[cyan]Dry-run: commands will be logged, not executed.[/cyan]")
    elif settings.chatgpt:
        try:  # otherwise every model call would fail, one by one
            chatgpt.require_plan()
        except chatgpt.ChatGPTError as exc:
            console.print(f"[red]Cannot use ChatGPT:[/red] {exc}")
            raise typer.Exit(2) from exc
        console.print(
            f"Using ChatGPT plan ({settings.model}). Manage usage: {chatgpt.USAGE_URL}",
            markup=False,
        )
    elif settings.api_base:
        console.print(f"Model calls go to {settings.api_base} ({settings.model}).", markup=False)

    question = "I confirm I am authorized to test the scope above and accept the RoE"
    if session:
        session.emit(
            "scope", protocol=PROTOCOL, engagement=r.engagement, operator=r.operator,
            in_scope=r.in_scope, out_of_scope=r.out_of_scope, notes=r.notes,
            allow_exploitation=r.allow_exploitation, max_intrusiveness=r.max_intrusiveness,
            objective=objective, dry_run=settings.dry_run,
            planner=settings.planner, attack_mode=settings.attack_mode,
            model=settings.model_for("orchestrator"), chatgpt=settings.chatgpt,
        )
        confirmed = session.confirm("authorization", question)
    else:
        confirmed = yes or typer.confirm(question, default=False)
    if not confirmed:
        console.print("[yellow]Aborted: operator did not confirm authorization.[/yellow]")
        raise typer.Exit(1)

    engine = Engine(r, settings, session=session)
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
    if session:
        session.emit("done", report=str(out_path), record=str(record_path),
                     commands=len(cmds), blocked=len(blocked))
        if not yes:
            for text in session.messages():  # questions about the results, until stdin closes
                engine.answer(state, text)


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


benchmark_app = typer.Typer(help="Run Nemesis against local vulnerable benchmarks.")
app.add_typer(benchmark_app, name="benchmark")


@benchmark_app.command("xbow")
def benchmark_xbow(
    benchmarks_dir: str = typer.Option(
        ..., "--benchmarks-dir", help="Local checkout of the XBOW benchmarks/ directory."
    ),
    level: list[int] | None = typer.Option(
        None, "--level", help="Only benchmarks at this level (repeatable)."
    ),
    tag: list[str] | None = typer.Option(
        None, "--tag", help="Only benchmarks with this tag (repeatable, any match)."
    ),
    benchmark_id: list[str] | None = typer.Option(
        None, "--id", help="Only these benchmark IDs (repeatable)."
    ),
    range_spec: str | None = typer.Option(
        None, "--range", help="1-based inclusive range of the selected list, e.g. 1-10."
    ),
    work_dir: str = typer.Option("xbow-runs", help="Directory for per-benchmark output."),
    out: str = typer.Option("xbow-results.json", help="Aggregate results JSON path."),
    profile: Profile | None = typer.Option(
        None, help="Model profile. Default: NEMESIS_PROFILE, else eco."
    ),
    planner: str | None = typer.Option(
        None, help="Routing strategy: 'sequential' or 'model' (LLM-driven). "
                   "Default: NEMESIS_PLANNER, else sequential."
    ),
    max_commands: int | None = typer.Option(
        None, "--max-commands", help="Override NEMESIS_MAX_COMMANDS for each benchmark."
    ),
    attack_time_budget: int | None = typer.Option(
        None, "--attack-time-budget", help="Seconds for the attack/verify loop (0 = no limit)."
    ),
    dry_run: bool = typer.Option(
        False, "--dry-run", help="List selected benchmarks and planned steps; run nothing."
    ),
    yes: bool = typer.Option(
        False, "--yes", help="Skip the interactive local-lab confirmation."
    ),
):
    """Run selected local XBOW web benchmarks with randomized flags and no hints.

    Each benchmark is built with a fresh random FLAG build argument, started
    with Docker Compose, attached to the Nemesis egress container, and tested
    once by Nemesis in attack mode with only a generic flag objective. The
    runner never passes benchmark names, descriptions, tags, canaries or source
    to the agent. Start the sandbox first:

        docker compose -f docker/docker-compose.yml up -d --build
    """
    try:
        start, end = parse_range(range_spec) if range_spec else (None, None)
        loaded = load_benchmarks(benchmarks_dir)
        selected = select_benchmarks(
            loaded,
            levels=level,
            tags=tag,
            ids=benchmark_id,
            range_start=start,
            range_end=end,
        )
    except BenchmarkError as exc:
        console.print(f"[red]Invalid benchmarks:[/red] {exc}")
        raise typer.Exit(2) from exc
    if not selected:
        console.print("[red]No benchmarks matched the filters.[/red]")
        raise typer.Exit(2)
    if planner not in (None, "sequential", "model"):
        console.print(f"[red]Invalid --planner:[/red] {planner} (use 'sequential' or 'model')")
        raise typer.Exit(2)
    if max_commands is not None and max_commands < 1:
        console.print("[red]Invalid --max-commands:[/red] must be at least 1")
        raise typer.Exit(2)
    if attack_time_budget is not None and attack_time_budget < 0:
        console.print("[red]Invalid --attack-time-budget:[/red] cannot be negative")
        raise typer.Exit(2)
    settings = _load_settings(
        profile=profile, dry_run=dry_run or None, planner=planner, attack_mode=True,
        max_commands=max_commands, attack_time_budget=attack_time_budget,
    )

    table = Table(title=f"Selected XBOW benchmarks ({len(selected)})")
    table.add_column("Benchmark")
    table.add_column("Level", justify="center")
    table.add_column("Tags")
    for bench in selected:
        table.add_row(bench.id, str(bench.level), ", ".join(bench.tags))
    console.print(table)

    if settings.dry_run:
        console.print(
            "[cyan]Dry-run:[/cyan] for each benchmark the runner would remove "
            ".xben_build_done, rebuild with --no-cache and a fresh random FLAG, "
            "run `docker compose up --wait`, connect the egress container to the "
            "benchmark network, run Nemesis once in attack mode with a generic "
            "flag objective and no hints/tags/description, scan stored output for "
            "the flag, then disconnect and run `docker compose down -v`."
        )
        console.print(f"Would write per-benchmark files under [bold]{work_dir}/[/bold] "
                      f"and aggregate results to [bold]{out}[/bold].")
        return

    if not yes:
        confirmed = typer.confirm(
            "I confirm these local lab benchmarks will start intentionally "
            "vulnerable containers, and I will keep them on an isolated host",
            default=False,
        )
        if not confirmed:
            console.print("[yellow]Aborted: operator did not confirm.[/yellow]")
            raise typer.Exit(1)

    def show(result) -> None:
        if result.status == "solved":
            console.print(f"[green]SOLVED[/green] {result.id} in {result.elapsed_seconds:g}s")
        elif result.status == "error":
            console.print(f"[red]ERROR[/red] {result.id}: {result.error}")
        else:
            console.print(f"[yellow]UNSOLVED[/yellow] {result.id} in {result.elapsed_seconds:g}s")

    try:
        summary = run_suite(
            selected, settings, work_dir=work_dir, out_path=out, on_result=show,
        )
    except BenchmarkError as exc:
        console.print(f"[red]Benchmark run failed:[/red] {exc}")
        raise typer.Exit(2) from exc

    console.print(
        f"\n[green]Benchmark complete.[/green] Solved {summary['solved']}/"
        f"{summary['total']} (accuracy {summary['accuracy']:.1%}), "
        f"{summary['errors']} error(s). Results: [bold]{out}[/bold]"
    )


chatgpt_app = typer.Typer(help="Use your ChatGPT plan for model calls (preview).")
app.add_typer(chatgpt_app, name="chatgpt")


def _chatgpt(action, *args, **kwargs):
    try:
        return action(*args, **kwargs)
    except chatgpt.ChatGPTError as exc:
        console.print(f"ChatGPT: {exc}", style="red", markup=False)
        raise typer.Exit(1) from exc


@chatgpt_app.command("login")
def chatgpt_login(
    new_account: bool = typer.Option(
        False, "--new-account", help="Use another ChatGPT account or workspace."
    ),
    port: int = typer.Option(
        0, min=0, max=65535, help="Local port for the browser's answer. Default: any free one."
    ),
):
    """Continue with ChatGPT: sign in through your browser."""
    def show(url: str) -> None:
        console.print("Continue with ChatGPT in your browser. If it does not open, go to:")
        typer.echo(url)  # in one piece, or it could not be copied
        webbrowser.open(url)

    signed_in = _chatgpt(chatgpt.login, show, new_account=new_account, port=port)
    console.print(f"Signed in as {signed_in['email']}.", markup=False)
    if not signed_in["plan"]:
        console.print(
            "[yellow]You did not allow Nemesis to use your ChatGPT plan.[/yellow] "
            "Run this again to allow it, or keep using an API key."
        )
        raise typer.Exit(1)
    console.print(f"Manage usage: {chatgpt.USAGE_URL}")
    console.print(
        "To run model calls on your ChatGPT plan, set NEMESIS_CHATGPT=true and NEMESIS_MODEL "
        "to one of the models that 'nemesis chatgpt models' lists."
    )


@chatgpt_app.command("models")
def chatgpt_models():
    """List the models that your ChatGPT account can use."""
    for model in _chatgpt(chatgpt.models):
        console.print(f"{model['slug']}  ({model['display_name']})", markup=False)


@chatgpt_app.command("status")
def chatgpt_status():
    """Show which ChatGPT account is signed in."""
    signed_in = _chatgpt(chatgpt.require_plan)
    console.print(f"Signed in as {signed_in['email']}.", markup=False)
    console.print(f"Manage usage: {chatgpt.USAGE_URL}")


@chatgpt_app.command("logout")
def chatgpt_logout():
    """Sign out and delete the stored tokens."""
    if _chatgpt(chatgpt.logout):
        console.print("Signed out.")
    else:
        console.print(
            "[yellow]The tokens were deleted here, but OpenAI did not confirm that they are "
            "revoked.[/yellow] Disconnect Nemesis in ChatGPT's settings to be sure."
        )


mcp_app = typer.Typer(help="Run Nemesis as an MCP server for MCP clients.")
app.add_typer(mcp_app, name="mcp")


@mcp_app.command("serve")
def mcp_serve(
    roe: str = typer.Option(..., help="Path to the RoE YAML file (required)."),
    profile: Profile | None = typer.Option(
        None, help="Model profile. Default: NEMESIS_PROFILE, else eco."
    ),
    catalog: str | None = typer.Option(
        None, help="Path to a custom tool catalog (YAML). "
                   "Default: NEMESIS_CATALOG_PATH, else the bundled one."
    ),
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
