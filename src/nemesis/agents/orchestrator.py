"""Orchestrator.

Owns the engagement objective and decides which specialist runs next by
delegating to a pluggable :class:`~nemesis.agents.planner.Planner`:

* ``sequential`` — deterministic pipeline (recon → exploit → post-exploit →
  report). Predictable and the default.
* ``model`` — an LLM chooses the next phase and may finish early.

In opt-in attack mode (``Settings.attack_mode``) the catalog-driven exploit
phase is replaced by the free-shell attack loop and verification:
recon → attack → verify → post-exploit → report.

Whichever planner is used, the orchestrator enforces a hard step cap so
autonomous runs stay bounded, and the ``next_agent`` it writes is what the
LangGraph router / Engine reads. Routing never executes anything; specialists
and the RoE-gated sandbox do.
"""

from __future__ import annotations

from ..config import Settings
from ..roe import RulesOfEngagement
from ..state import EngagementState
from ..tools.registry import ToolRegistry
from .base import Agent
from .planner import Planner, make_planner


class Orchestrator(Agent):
    role = "orchestrator"
    phase = "recon"

    def __init__(
        self,
        roe: RulesOfEngagement,
        settings: Settings,
        registry: ToolRegistry,
        planner: Planner | None = None,
    ):
        super().__init__(roe, settings, registry)
        self.planner = planner or make_planner(roe, settings)

    def system_prompt(self) -> str:
        return (
            "You are the orchestrator of an authorized red-team engagement. You "
            "pursue the operator's objective by sequencing specialist agents, "
            "always within the approved scope and Rules of Engagement."
        )

    def _owed(self, state: EngagementState) -> str:
        """A phase still to come that has a check the operator approved, if any."""
        context = state.get("context", {})
        wanted = {d.phase for d in context.get("operator_decisions", {}).values() if d.approved}
        return next(
            (p for p, flag in self.planner.phases if p in wanted and not context.get(flag)), ""
        )

    def act(self, state: EngagementState) -> dict:
        step = state.get("step", 0)

        # Safety stop: hard cap on autonomous steps, regardless of planner.
        if step >= self.settings.max_steps:
            return {"next_agent": "reporter", "step": step + 1,
                    "messages": [{"role": self.role, "content": "Step cap reached; finalizing."}]}

        nxt = self.planner.choose_next(state)
        if nxt == "reporter" and (owed := self._owed(state)):
            nxt, self.planner.reason = owed, "The operator approved a check in this phase."
        phase = "report" if nxt == "reporter" else nxt
        return {
            "next_agent": nxt,
            "phase": phase,
            "step": step + 1,
            "findings": self.fallback_findings(self.planner),
            "messages": [{"role": self.role,
                          "content": f"[{self.settings.planner}] routing to {nxt}."}],
        }
