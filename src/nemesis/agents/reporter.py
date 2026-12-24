"""Reporting agent.

Turns the accumulated findings and the full command audit log into a structured
engagement report. The report is deterministic in shape (so it is easy to diff
and review) and the model is used to write the executive narrative.
"""

from __future__ import annotations

from ..state import EngagementState
from .base import Agent


class ReporterAgent(Agent):
    role = "reporter"
    phase = "report"

    def system_prompt(self) -> str:
        return (
            "You are the reporting lead on an authorized red-team engagement. "
            "Write a concise, factual executive summary from the findings "
            "provided. Be precise about what was demonstrated versus suspected, "
            "and give clear, prioritized remediation guidance."
        )

    def act(self, state: EngagementState) -> dict:
        findings = state.get("findings", [])
        commands = state.get("commands", [])

        finding_lines = "\n".join(
            f"- [{f.severity.upper()}] {f.title} — {f.target}\n  {f.detail}"
            for f in findings
        ) or "No findings recorded."

        narrative = self.llm.complete(
            self.system_prompt(),
            [{"role": "user", "content": f"{self._ctx(state)}\n\nFindings:\n{finding_lines}"}],
        )

        executed = sum(1 for c in commands if c.executed)
        blocked = sum(1 for c in commands if not c.allowed)
        audit = "\n".join(
            f"- [{'RAN' if c.executed else 'BLOCKED' if not c.allowed else 'DRY'}] "
            f"({c.agent}) {c.command}" + (f"  — {c.reason}" if c.reason else "")
            for c in commands
        ) or "No commands recorded."

        report = (
            f"# Nemesis Engagement Report\n\n"
            f"**Engagement:** {self.roe.engagement}\n"
            f"**Operator:** {self.roe.operator}\n"
            f"**Objective:** {state.get('objective', '')}\n"
            f"**Scope:** {', '.join(self.roe.in_scope)}\n\n"
            f"## Executive summary\n\n{narrative}\n\n"
            f"## Findings\n\n{finding_lines}\n\n"
            f"## Command audit log\n\n"
            f"Commands executed: {executed} · blocked (out of scope): {blocked}\n\n"
            f"{audit}\n"
        )
        return {
            "report": report,
            "phase": "done",
            "messages": [{"role": self.role, "content": "Report generated."}],
        }
