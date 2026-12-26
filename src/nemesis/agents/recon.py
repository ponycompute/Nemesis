"""Reconnaissance agent.

Enumerates in-scope targets with passive/active discovery tools. Recon never
requires ``allow_exploitation`` — it only observes. Live hosts that it finds in an
approved range are put in ``context`` so later checks can act on them.
"""

from __future__ import annotations

from ..state import EngagementState
from .tool_loop import ToolAgent


class ReconAgent(ToolAgent):
    role = "recon"
    phase = "recon"
    label = "Recon"

    def system_prompt(self) -> str:
        return (
            "You are the reconnaissance specialist on an authorized red-team "
            "engagement. Your job is to map the approved attack surface: hosts, "
            "open ports, services, and web technologies — nothing more. Only ever "
            "reference targets inside the approved scope. Summarize what you find "
            "and what is worth investigating next."
        )

    def act(self, state: EngagementState) -> dict:
        return self.run_tools(state)
