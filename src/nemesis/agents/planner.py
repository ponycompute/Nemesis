"""Planning strategies for the orchestrator.

The orchestrator decides which specialist runs next. That decision is pluggable:

* :class:`SequentialPlanner` — the deterministic pipeline (recon → exploit →
  post-exploit → report). Predictable and fully auditable; the default.
* :class:`ModelPlanner` — an LLM chooses the next phase from the phases not yet
  completed, and may choose to finish early (e.g. go straight to reporting if
  recon surfaced nothing worth exploiting). This is the "autonomous" decision.

Both are bounded by the same guarantees, which is what keeps model-driven
planning safe:

- The planner only ever *routes*; it never executes anything. All actions still
  run through the specialist agents and the RoE-gated sandbox.
- Each engagement phase runs at most once, so the graph always terminates.
- Any invalid/unparseable model output falls back to the deterministic choice.
- The orchestrator's hard step cap applies regardless of planner.
"""

from __future__ import annotations

import json

from ..config import Settings
from ..llm import LLM, make_llm
from ..roe import RulesOfEngagement
from ..state import EngagementState

# The ordered phases and the context flag that marks each one complete.
PHASE_FLAGS: list[tuple[str, str]] = [
    ("recon", "recon_done"),
    ("exploit", "exploit_done"),
    ("post_exploit", "post_exploit_done"),
]

# Agents the planner is allowed to route to. "reporter" always ends the run.
VALID_CHOICES = {"recon", "exploit", "post_exploit", "reporter"}


class Planner:
    """Chooses the next agent to run (or ``"reporter"`` to finish)."""

    def choose_next(self, state: EngagementState) -> str:  # pragma: no cover
        raise NotImplementedError

    @staticmethod
    def _remaining(state: EngagementState) -> list[str]:
        ctx = state.get("context", {})
        return [phase for phase, flag in PHASE_FLAGS if not ctx.get(flag)]


class SequentialPlanner(Planner):
    """Deterministic: run the next not-yet-done phase, else report."""

    def choose_next(self, state: EngagementState) -> str:
        remaining = self._remaining(state)
        return remaining[0] if remaining else "reporter"


class ModelPlanner(Planner):
    """LLM-driven: pick the next phase among those remaining, or finish early.

    Falls back to :class:`SequentialPlanner` on any invalid or unparseable
    response, so a misbehaving model can never route out of bounds or stall.
    """

    def __init__(self, roe: RulesOfEngagement, settings: Settings, llm: LLM | None = None):
        self.roe = roe
        self.settings = settings
        self.llm = llm or make_llm("orchestrator", settings)
        self._fallback = SequentialPlanner()

    def _system(self) -> str:
        return (
            "You are the planning brain of an authorized red-team engagement. "
            "Given the objective, the approved scope, and findings so far, decide "
            "which phase should run next to make progress — or decide the "
            "engagement is complete and should be reported. You never execute "
            "anything; you only choose the next phase. Choose only from the "
            "phases offered. Prefer finishing early when further phases would add "
            "no value (for example, nothing exploitable was found, or "
            "exploitation is not authorized). Respond with ONLY a JSON object: "
            '{"next": "<phase|report>", "reason": "<one sentence>"}'
        )

    def _prompt(self, state: EngagementState, remaining: list[str]) -> str:
        findings = state.get("findings", [])
        recent = "\n".join(f"- [{f.severity}] {f.title}" for f in findings[-10:]) or "(none yet)"
        choices = remaining + ["report"]
        return (
            f"Objective: {state.get('objective', '')}\n"
            f"Approved scope: {', '.join(self.roe.in_scope)}\n"
            f"Exploitation authorized: {self.roe.allow_exploitation}\n"
            f"Phases already completed: "
            f"{[p for p, _ in PHASE_FLAGS if p not in remaining] or '(none)'}\n"
            f"Findings so far:\n{recent}\n\n"
            f"Choose the next step. Valid values for \"next\": {choices}"
        )

    def choose_next(self, state: EngagementState) -> str:
        remaining = self._remaining(state)
        if not remaining:
            return "reporter"

        try:
            raw = self.llm.complete(self._system(), [{"role": "user",
                                    "content": self._prompt(state, remaining)}])
            choice = self._parse(raw, remaining)
        except Exception:
            choice = None

        if choice is None:
            return self._fallback.choose_next(state)
        return choice

    @staticmethod
    def _parse(raw: str, remaining: list[str]) -> str | None:
        """Extract a valid routing choice from the model's response, or None."""
        start, end = raw.find("{"), raw.rfind("}")
        if start == -1 or end == -1 or end < start:
            return None
        try:
            obj = json.loads(raw[start : end + 1])
        except (json.JSONDecodeError, ValueError):
            return None
        nxt = str(obj.get("next", "")).strip().lower()
        if nxt in ("report", "reporter", "done"):
            return "reporter"
        # A phase is only valid if it is offered (i.e. not already completed).
        if nxt in remaining and nxt in VALID_CHOICES:
            return nxt
        return None


def make_planner(roe: RulesOfEngagement, settings: Settings) -> Planner:
    if settings.planner == "model":
        return ModelPlanner(roe, settings)
    return SequentialPlanner()
