"""Orchestrator.

Owns the engagement objective and decides which specialist runs next. The MVP
orchestrator is a deterministic phase sequencer — recon → exploit →
post-exploit → report — which keeps autonomous runs bounded and easy to audit.
The ``next_agent`` it writes is what the LangGraph router reads.

A future version can replace the deterministic policy with a model-driven
planner (see docs/ARCHITECTURE.md) without changing the graph wiring.
"""

from __future__ import annotations

from ..state import EngagementState
from .base import Agent

# Ordered pipeline. Each entry maps a "done" flag in context to the next agent.
_PIPELINE = [
    ("recon_done", "recon"),
    ("exploit_done", "exploit"),
    ("post_exploit_done", "post_exploit"),
    ("report_done", "reporter"),
]


class Orchestrator(Agent):
    role = "orchestrator"
    phase = "recon"

    def system_prompt(self) -> str:
        return (
            "You are the orchestrator of an authorized red-team engagement. You "
            "pursue the operator's objective by sequencing specialist agents, "
            "always within the approved scope and Rules of Engagement."
        )

    def act(self, state: EngagementState) -> dict:
        ctx = state.get("context", {})
        step = state.get("step", 0)

        # Safety stop: hard cap on autonomous steps.
        if step >= self.settings.max_steps:
            return {"next_agent": "reporter", "step": step + 1,
                    "messages": [{"role": self.role, "content": "Step cap reached; finalizing."}]}

        for flag, agent in _PIPELINE:
            if not ctx.get(flag):
                phase = "report" if agent == "reporter" else agent
                return {
                    "next_agent": agent,
                    "phase": phase,
                    "step": step + 1,
                    "messages": [{"role": self.role, "content": f"Routing to {agent}."}],
                }

        return {"next_agent": "reporter", "step": step + 1,
                "messages": [{"role": self.role, "content": "Pipeline complete."}]}
