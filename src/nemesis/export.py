"""Save an engagement and export it to files that can be shared.

The engagement record (JSON) is the complete result of a run: the Rules of
Engagement, every finding with its evidence, and every command with its output.
The other formats are rendered from a saved record alone, so exporting never
needs the sandbox, a model or the target, and never repeats a test:

* ``.html`` — a report to read or print, with the attack chain drawn as a graph: one
  file, no scripts, nothing loaded.
* ``.csv`` — the attack timeline, one row per command, with the ``message``,
  ``datetime`` and ``timestamp_desc`` columns that Timesketch imports. Defenders
  can line it up with their own logs.

Raw tool output stays in the record. The exports leave it out, because it can
hold sensitive data from the target; findings still quote their evidence.

Findings and commands contain text the target controls. HTML output escapes it,
and CSV output keeps spreadsheets from running it as a formula.
"""

from __future__ import annotations

import csv
import io
from collections import Counter
from collections.abc import Callable
from datetime import datetime, timezone
from html import escape
from itertools import groupby
from pathlib import Path
from typing import Literal, get_args

from markdown_it import MarkdownIt
from pydantic import BaseModel, Field, ValidationError

from .attack_chain import HostNode, Issue, ServiceNode, build_attack_chain
from .config import Settings
from .roe import RulesOfEngagement
from .state import CommandRecord, EngagementState, Finding, Severity, SummaryCheck
from .summary_check import describe


class ExportError(Exception):
    """Raised when a record cannot be read or a format is not supported."""


class EngagementRecord(BaseModel):
    """Everything one engagement produced. This is the JSON file's schema."""

    schema_version: Literal[1] = 1
    generated_at: str = Field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    objective: str
    dry_run: bool
    planner: str
    roe: RulesOfEngagement
    summary: str = ""  # written by a model, so not evidence
    summary_check: SummaryCheck | None = None  # None if no model wrote it, and in older records
    operator_messages: list[str] = Field(default_factory=list)  # said during the run
    findings: list[Finding]
    commands: list[CommandRecord]

    @classmethod
    def from_state(
        cls, state: EngagementState, roe: RulesOfEngagement, settings: Settings
    ) -> EngagementRecord:
        return cls(
            objective=state.get("objective", ""),
            dry_run=settings.dry_run,
            planner=settings.planner,
            roe=roe,
            summary=state.get("summary", ""),
            summary_check=state.get("summary_check"),
            operator_messages=state.get("context", {}).get("operator_notes", []),
            findings=state.get("findings", []),
            commands=state.get("commands", []),
        )

    @classmethod
    def load(cls, path: str | Path) -> EngagementRecord:
        try:
            return cls.model_validate_json(Path(path).read_bytes())
        except OSError as exc:
            raise ExportError(f"cannot read {path}: {exc.strerror}") from exc
        except ValidationError as exc:
            first = exc.errors()[0]
            where = ".".join(str(x) for x in first["loc"])
            raise ExportError(
                f"{path} is not a valid engagement record: "
                f"{where + ': ' if where else ''}{first['msg']}"
            ) from exc

    def save(self, path: str | Path) -> None:
        Path(path).write_text(self.model_dump_json(indent=2) + "\n", encoding="utf-8")

    def timeline(self) -> list[CommandRecord]:
        """Every command in the order it was started, or refused."""
        return sorted(self.commands, key=_when)


def _when(c: CommandRecord) -> str:
    return c.started_at or c.created_at


def _evidence_counts(c: CommandRecord) -> tuple[int, int]:
    confirmed = sum(1 for e in c.evidence if e.status == "confirmed")
    return confirmed, len(c.evidence) - confirmed


# --- CSV timeline ---------------------------------------------------------


def _cell(value: object) -> str:
    """A cell that a spreadsheet shows as text, whatever it starts with."""
    text = "" if value is None else str(value)
    return f"'{text}" if text.startswith(("=", "+", "-", "@", "\t", "\r", "\n")) else text


def render_timeline_csv(record: EngagementRecord) -> str:
    rows = io.StringIO()
    writer = csv.writer(rows, lineterminator="\n")
    writer.writerow([
        "datetime", "timestamp_desc", "message", "finished_at", "agent", "tool", "intensity",
        "target", "command", "outcome", "exit_code", "evidence_confirmed",
        "evidence_suspected", "reason",
    ])
    for c in record.timeline():
        if c.executed:
            desc = "Command started" if c.started_at else "Command finished"
        else:
            desc = "Command not executed" if c.allowed else "Command blocked"
        confirmed, suspected = _evidence_counts(c)
        writer.writerow([_cell(v) for v in (
            _when(c), desc, f"{c.agent}/{c.tool or 'adhoc'}: {c.command} ({c.outcome})",
            c.created_at if c.executed else "", c.agent, c.tool, c.intensity, c.target,
            c.command, c.outcome, c.exit_code, confirmed, suspected, c.reason,
        )])
    return rows.getvalue()


# --- HTML report ----------------------------------------------------------

# Model text is Markdown. Raw HTML is escaped, and links and images are left as
# text, because a target can influence what a model writes.
_MARKDOWN = MarkdownIt("commonmark", {"html": False}).enable("table").disable(
    ["link", "image", "autolink", "reference"]
)

_CSS = """
:root { color-scheme: light; }
body { font: 15px/1.55 system-ui, sans-serif; color: #1c2024; background: #fff;
  max-width: 1040px; margin: 0 auto; padding: 32px 24px; }
h1 { font-size: 26px; margin: 0 0 4px; }
h2 { font-size: 19px; margin: 36px 0 12px; border-bottom: 1px solid #d9dce0;
  padding-bottom: 6px; }
h3 { font-size: 16px; margin: 0 0 4px; }
.muted { color: #5b636b; }
.banner { background: #fff3d1; border: 1px solid #d9b44a; padding: 10px 14px; margin: 16px 0; }
dl { display: grid; grid-template-columns: max-content 1fr; gap: 4px 20px; margin: 16px 0; }
dt { color: #5b636b; }
dd { margin: 0; overflow-wrap: anywhere; }
.finding { border: 1px solid #d9dce0; border-radius: 6px; padding: 14px 16px; margin: 12px 0;
  overflow-wrap: anywhere; }
.sev { display: inline-block; font-size: 12px; font-weight: 600; border-radius: 4px;
  padding: 1px 8px; margin-right: 6px; background: #e8eaed; color: #1c2024; }
.critical { background: #7d1128; color: #fff; }
.high { background: #b3261e; color: #fff; }
.medium { background: #f2b64c; }
.low { background: #cfe0f7; }
pre { font: 13px/1.45 ui-monospace, monospace; background: #f5f6f7; padding: 10px 12px;
  white-space: pre-wrap; overflow-wrap: anywhere; }
code { font: 13px ui-monospace, monospace; overflow-wrap: anywhere; }
.model { border: 1px dashed #9aa1a8; border-radius: 6px; padding: 4px 16px 10px; margin: 12px 0;
  overflow-wrap: anywhere; }
.model h1, .model h2, .model h3, .model h4 { font-size: 15px; border: 0; margin: 12px 0 4px; }
.label { font-size: 12px; color: #5b636b; margin: 6px 0; }
table { border-collapse: collapse; width: 100%; font-size: 13px; }
th, td { text-align: left; vertical-align: top; padding: 6px 10px 6px 0;
  border-bottom: 1px solid #e4e6e9; overflow-wrap: anywhere; }
th { overflow-wrap: normal; }
.scroll, .model { overflow-x: auto; }
.timeline { table-layout: fixed; min-width: 720px; }
.time { width: 92px; } .took { width: 64px; } .tool { width: 150px; } .result { width: 190px; }
.blocked { color: #b3261e; }
.chain, .chain ul { list-style: none; margin: 0; padding: 0; }
.chain { min-width: 720px; font-size: 13px; }
.chain li { display: flex; align-items: center; position: relative; }
.chain > li { margin: 0 0 14px; }
.chain ul { flex: 1; margin-left: 28px; }
.chain ul li { padding: 4px 0 4px 28px; }
/* A trunk beside the children, and a branch from it to each of them. */
.chain .linked::after { content: ""; position: absolute; left: 100%; top: 50%; width: 30px;
  border-top: 2px solid #7b838b; }
.chain ul li::before { content: ""; position: absolute; left: 0; top: 50%; width: 28px;
  border-top: 2px solid #7b838b; }
.chain ul li.suspected::before { border-top-style: dashed; }
.trunk { position: absolute; left: 0; top: 0; bottom: 0; border-left: 2px solid #7b838b; }
.chain li:first-child > .trunk { top: 50%; }
.chain li:last-child > .trunk { bottom: 50%; }
.node { position: relative; flex: none; box-sizing: border-box; width: 190px;
  border: 1px solid #7b838b; border-radius: 6px; padding: 7px 10px; background: #fff;
  overflow-wrap: anywhere; }
.issue > .node { flex: 1; width: auto; border-width: 2px; }
.suspected > .node { border: 1px dashed #7b838b; }
.node b, .node small { display: block; }
.node small { color: #5b636b; font-size: 12px; }
@media print { body { padding: 0; max-width: none; } .timeline { min-width: 0; }
  .chain { min-width: 0; } .node { width: 150px; } .chain ul li { break-inside: avoid; }
  h2, h3 { break-after: avoid; }
  tr { break-inside: avoid; } thead { display: table-header-group; } }
"""


def _model_text(text: str) -> str:
    return (
        '<div class="model"><p class="label">Written by a model. Not evidence.</p>'
        f"{_MARKDOWN.render(text)}</div>"
    )


def _summary_check(check: SummaryCheck | None) -> str:
    if check is None:
        return ""
    html = f'<p class="muted">{escape(describe(check))}</p>'
    if check.conflicts:
        rows = "".join(
            f"<li>“{escape(c.quote)}”<br><b>Audit log:</b> {escape(c.log)}.</li>"
            for c in check.conflicts
        )
        html += (
            '<div class="banner"><b>The audit log contradicts the summary below.</b>'
            f"<ul>{rows}</ul></div>"
        )
    return html


def _detail(text: str) -> str:
    """A finding's detail, in which quoted lines are a model's text."""
    parts = []
    for is_model, group in groupby(text.splitlines(), key=lambda x: x.startswith(">")):
        lines = list(group)
        if is_model:
            parts.append(_model_text("\n".join(x[1:].removeprefix(" ") for x in lines)))
        elif body := "\n".join(lines).strip():
            parts.append(f"<p>{escape(body)}</p>")
    return "".join(parts)


def _finding(f: Finding) -> str:
    html = (
        f'<div class="finding"><h3><span class="sev {f.severity}">{f.severity.upper()}</span>'
        f'{escape(f.title)}</h3><p class="muted">{escape(f.target)}</p>{_detail(f.detail)}'
    )
    if f.evidence:
        html += (
            f"<p>Evidence from <code>{escape(f.evidence.command)}</code>:</p>"
            f"<pre>{escape(f.evidence.excerpt)}</pre>"
        )
    return html + "</div>"


def _utc(stamp: str) -> datetime | None:
    try:
        return datetime.fromisoformat(stamp).astimezone(timezone.utc)
    except ValueError:
        return None


def _took(c: CommandRecord) -> str:
    start, end = _utc(c.started_at or ""), _utc(c.created_at)
    if start is None or end is None:
        return ""
    seconds = (end - start).total_seconds()
    return f"{seconds:.1f} s" if seconds < 60 else f"{int(seconds // 60)} m {int(seconds % 60)} s"


def _timeline_rows(record: EngagementRecord) -> str:
    rows, day = [], ""
    for c in record.timeline():
        when = _utc(_when(c))
        date, time = when.strftime("%Y-%m-%d %H:%M:%S").split() if when else ("", _when(c))
        if date != day:
            day = date
            rows.append(f'<tr><th colspan="5">{escape(date)}</th></tr>')
        result = escape(c.outcome)
        if not c.allowed:
            result = f'<span class="blocked">{result}</span>'
        if c.reason:
            result += f"<br>{escape(c.reason)}"
        if c.evidence:
            confirmed, suspected = _evidence_counts(c)
            result += f"<br>{confirmed} confirmed, {suspected} suspected"
        grade = f" (intensity {c.intensity})" if c.intensity else ""
        rows.append(
            f"<tr><td>{escape(time)}</td><td>{_took(c)}</td>"
            f'<td>{escape(c.tool or "adhoc")}<br><span class="muted">{escape(c.agent)}'
            f"{grade}</span></td><td><code>{escape(c.command)}</code></td><td>{result}</td></tr>"
        )
    return "".join(rows)


def _chain_issue(issue: Issue) -> str:
    e = issue.evidence
    if issue.confirmed:
        status, label = "confirmed", f'<span class="sev {e.severity}">{e.severity.upper()}</span>'
    else:
        status, label = "suspected", ""
    source = f"{status.capitalize()} by {issue.tool}" + (f" ({e.check})" if e.check else "")
    return (
        f'<li class="issue {status}"><i class="trunk"></i><div class="node">'
        f"<b>{label}{escape(e.title)}</b>"
        f"<small>{escape('. '.join([source, *e.ids[:3]]))}</small></div></li>"
    )


def _chain_service(s: ServiceNode) -> str:
    issues = "".join(map(_chain_issue, s.issues))
    name = f"{s.port} {s.protocol}".strip() if s.port else "Whole host"
    return (
        f'<li><i class="trunk"></i><div class="node{" linked" if issues else ""}">'
        f"<b>{escape(name)}</b><small>Reported by {escape(s.found_by)}</small></div>"
        f"{f'<ul>{issues}</ul>' if issues else ''}</li>"
    )


def _chain_host(h: HostNode) -> str:
    return (
        f'<li><div class="node linked"><b>{escape(h.name)}</b>'
        f"<small>Seen by {escape(h.found_by)}</small></div>"
        f"<ul>{''.join(map(_chain_service, h.services.values()))}</ul></li>"
    )


def _attack_chain(record: EngagementRecord) -> str:
    hosts = build_attack_chain(record.timeline())
    linked = [h for h in hosts if h.services]
    bare = [h.name for h in hosts if not h.services]
    if not hosts:
        return "<p>No live host, service or issue was observed.</p>"
    html = (
        '<p class="muted">Host, service, then issue, as tools reported them. A solid box is a '
        "confirmed issue and a dashed one is only suspected. A link does not mean that an issue "
        "was exploited, or that issues can be combined. Only HTTP and TLS services, and ports "
        "with an issue, are shown. No issue does not mean that a service is safe: the timeline "
        "lists what was checked.</p>"
    )
    if linked:
        rows = "".join(map(_chain_host, linked))
        html += f'<div class="scroll"><ul class="chain">{rows}</ul></div>'
    if bare:
        html += f"<p>Live hosts with nothing to show here: {escape(', '.join(bare))}.</p>"
    return html


def render_html(record: EngagementRecord) -> str:
    roe = record.roe
    order = {s: i for i, s in enumerate(reversed(get_args(Severity)))}
    rated = sorted(
        (f for f in record.findings if f.severity != "info"), key=lambda f: order[f.severity]
    )
    other = [f for f in record.findings if f.severity == "info"]
    counts = Counter(f.severity for f in rated)
    totals = ", ".join(f"{counts[s]} {s}" for s in order if counts[s]) or "none"
    executed = sum(c.executed for c in record.commands)
    blocked = sum(not c.allowed for c in record.commands)
    generated = _utc(record.generated_at)
    facts = {
        "Objective": record.objective,
        "Operator": roe.operator,
        "Authorized": roe.authorized_at,
        "In scope": ", ".join(roe.in_scope),
        "Excluded": ", ".join(roe.out_of_scope) or "none",
        "Exploitation": "allowed" if roe.allow_exploitation else "not allowed",
        "Max intrusiveness": f"{roe.max_intrusiveness} of 5",
        "Notes": roe.notes.strip() or "none",
        "Confirmed findings": totals,
        "Commands": f"{executed} executed, {blocked} blocked, {len(record.commands)} recorded",
    }
    banner = (
        '<p class="banner">Dry run: no command was executed, so nothing was tested.</p>'
        if record.dry_run else ""
    )
    return (
        '<!DOCTYPE html>\n<html lang="en"><head><meta charset="utf-8">'
        '<meta http-equiv="Content-Security-Policy" '
        "content=\"default-src 'none'; style-src 'unsafe-inline'\">"
        '<meta name="viewport" content="width=device-width, initial-scale=1">'
        f"<title>Nemesis report: {escape(roe.engagement)}</title><style>{_CSS}</style></head><body>"
        f'<h1>{escape(roe.engagement)}</h1><p class="muted">Nemesis engagement report, '
        f"{generated.strftime('%Y-%m-%d %H:%M UTC') if generated else ''}</p>{banner}<dl>"
        + "".join(f"<dt>{k}</dt><dd>{escape(v)}</dd>" for k, v in facts.items())
        + "</dl><h2>Executive summary</h2>"
        + _summary_check(record.summary_check)
        + (_model_text(record.summary) if record.summary else "<p>None recorded.</p>")
        + "<h2>Attack chain</h2>"
        + _attack_chain(record)
        + "<h2>Confirmed findings</h2>"
        + ("".join(map(_finding, rated)) or "<p>No vulnerability was confirmed.</p>")
        + "<h2>Suspected issues and notes</h2>"
        + ("".join(map(_finding, other)) or "<p>None recorded.</p>")
        + '<h2>Attack timeline</h2><p class="muted">Times are UTC.</p>'
        '<div class="scroll"><table class="timeline"><thead><tr>'
        '<th class="time">Time</th><th class="took">Took</th>'
        '<th class="tool">Tool</th><th>Command</th><th class="result">Result</th></tr></thead>'
        f"<tbody>{_timeline_rows(record)}</tbody></table></div></body></html>\n"
    )


RENDERERS: dict[str, Callable[[EngagementRecord], str]] = {
    ".html": render_html,
    ".csv": render_timeline_csv,
}


def renderer_for(path: str | Path) -> Callable[[EngagementRecord], str]:
    """The renderer for a file name's extension."""
    suffix = Path(path).suffix.lower()
    if suffix not in RENDERERS:
        raise ExportError(f"cannot export to {path}: use a name ending in {' or '.join(RENDERERS)}")
    return RENDERERS[suffix]
