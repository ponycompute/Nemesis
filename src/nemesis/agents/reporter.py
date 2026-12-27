"""Reporting agent.

Turns the accumulated findings and the full command audit log into a structured
engagement report. The report is deterministic in shape (so it is easy to diff
and review) and the model is used to write the executive narrative.
"""

from __future__ import annotations

from ..llm import describe_error
from ..state import EngagementState, SummaryCheck
from ..summary_check import EXTRACT_SYSTEM, check_summary, describe, extract_prompt
from .base import NO_COMMENTARY, Agent, quoted


class ReporterAgent(Agent):
    role = "reporter"
    phase = "report"

    def system_prompt(self) -> str:
        return (
            "You are the reporting lead on an authorized red-team engagement. "
            "Write a concise, factual executive summary from the findings "
            "provided. Only findings rated above INFO are confirmed: never call "
            "anything else confirmed or give it a severity, even if an earlier "
            "analysis does. Say plainly if nothing was confirmed. Take what was and "
            "was not tested from the audit log only: an earlier analysis may call a "
            "check outstanding that ran later. Give clear, "
            "prioritized remediation guidance."
        )

    def _check(self, state: EngagementState, summary: str) -> SummaryCheck | None:
        """Compare the summary with the audit log; None if no model wrote one."""
        if self.settings.dry_run or summary.startswith(NO_COMMENTARY):
            return None
        try:
            reply = self.llm.complete(EXTRACT_SYSTEM, [
                {"role": "user", "content": extract_prompt(summary, self.registry)}
            ])
            return check_summary(
                reply, summary, self.registry, state.get("commands", []),
                state.get("context", {}).get("skipped", []),
            )
        except ValueError:
            return SummaryCheck(error="the model's list of statements was not readable")
        except Exception as exc:
            return SummaryCheck(error=describe_error(exc))

    def act(self, state: EngagementState) -> dict:
        findings = state.get("findings", [])
        commands = state.get("commands", [])

        def _finding(f) -> str:
            text = f"- [{f.severity.upper()}] {f.title} — {f.target}\n  {f.detail}"
            if f.evidence:
                # An indented block, so quoted output cannot alter the report.
                quoted = "\n".join(f"      {x}" for x in f.evidence.excerpt.splitlines())
                text += f"\n\n  Evidence from `{f.evidence.command}`:\n\n{quoted}\n"
            return text

        finding_lines = "\n".join(_finding(f) for f in findings) or "No findings recorded."

        narrative = self.ask(f"{self._ctx(state)}\n\nFindings:\n{finding_lines}")

        check = self._check(state, narrative)
        checked = ""
        if check:
            checked = f"_{describe(check)}_\n\n" + "".join(
                f"- **The audit log contradicts the summary:** “{c.quote}”\n"
                f"  Audit log: {c.log}.\n\n"
                for c in check.conflicts
            )

        executed = sum(1 for c in commands if c.executed)
        blocked = sum(1 for c in commands if not c.allowed)

        def _status(c) -> str:
            return "RAN" if c.executed else "BLOCKED" if not c.allowed else "DRY"

        def _tool(c) -> str:
            return f"{c.tool or 'adhoc'} (i{c.intensity})" if c.intensity else (c.tool or "adhoc")

        def _result(c) -> str:
            if not c.executed:
                return ""
            confirmed = sum(1 for e in c.evidence if e.status == "confirmed")
            return (
                f"  — {c.outcome}; evidence: {confirmed} confirmed, "
                f"{len(c.evidence) - confirmed} suspected"
            )

        audit = "\n".join(
            f"- [{_status(c)}] ({c.agent}) {_tool(c)}: {c.command}" + _result(c)
            + (f"  — {c.reason}" if c.reason else "")
            for c in commands
        ) or "No commands recorded."

        # Attack timeline — ordered by time, tying each tool use to a moment.
        # This is the replayable record the audit report is built on.
        timeline = "\n".join(
            f"- {c.when} · {_status(c)} · {c.agent}/{_tool(c)} → "
            f"{c.target or '(no target)'}" + _result(c)
            + (f"  — finished {c.created_at}" if c.started_at else "")
            + (f"  [{c.reason}]" if c.reason else "")
            for c in sorted(commands, key=lambda x: x.when)
        ) or "No actions recorded."

        report = (
            f"# Nemesis Engagement Report\n\n"
            f"**Engagement:** {self.roe.engagement}\n"
            f"**Operator:** {self.roe.operator}\n"
            f"**Objective:** {state.get('objective', '')}\n"
            f"**Scope:** {', '.join(self.roe.in_scope)}\n\n"
            f"## Executive summary\n\n"
            f"_Written by a model. Only the findings below that quote evidence are proven._\n\n"
            f"{checked}"
            f"{quoted(narrative)}\n\n"
            f"## Findings\n\n{finding_lines}\n\n"
            f"## Attack timeline\n\n"
            f"_Each line opens with the time the command started, or was refused or logged "
            f"without running. The HTML and CSV timelines use the same times._\n\n{timeline}\n\n"
            f"## Command audit log\n\n"
            f"Commands executed: {executed} · blocked: {blocked}\n\n"
            f"{audit}\n"
        )
        return {
            "report": report,
            "summary": narrative,
            "summary_check": check,
            "phase": "done",
            "messages": [{"role": self.role, "content": "Report generated."}],
        }
