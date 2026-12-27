"""Engagement orchestration.

Two equivalent ways to run the agent pipeline:

* :class:`Engine` — a dependency-light driver that steps the orchestrator and
  specialists directly. It is what the CLI and tests use, so Nemesis runs end to
  end (in dry-run) without LangGraph installed.
* :func:`build_graph` — constructs the equivalent ``langgraph.StateGraph`` for
  operators who want streaming, checkpointing, and resumable engagements.

Both share the same agents, state, and — crucially — the same RoE gate.
"""

from __future__ import annotations

from .agents import (
    AttackAgent,
    ExploitAgent,
    Orchestrator,
    PostExploitAgent,
    ReconAgent,
    ReporterAgent,
    VerifierAgent,
)
from .config import Settings
from .roe import RulesOfEngagement
from .session import Session
from .state import EngagementState
from .tools.catalog import load_catalog
from .tools.registry import ToolRegistry, default_registry


def _resolve_registry(settings: Settings, registry: ToolRegistry | None) -> ToolRegistry:
    """Pick the tool catalog: explicit > settings.catalog_path > bundled default."""
    if registry is not None:
        return registry
    if settings.catalog_path:
        return load_catalog(settings.catalog_path)
    return default_registry()


def _make_agents(roe: RulesOfEngagement, settings: Settings, registry: ToolRegistry) -> dict:
    agents = {
        "orchestrator": Orchestrator(roe, settings, registry),
        "recon": ReconAgent(roe, settings, registry),
        "exploit": ExploitAgent(roe, settings, registry),
        "post_exploit": PostExploitAgent(roe, settings, registry),
        "reporter": ReporterAgent(roe, settings, registry),
    }
    if settings.attack_mode:
        # Opt-in phases: the free-shell attack loop and reproduction/control
        # verification. Default runs keep the exact same graph as before.
        agents["attack"] = AttackAgent(roe, settings, registry)
        agents["verify"] = VerifierAgent(roe, settings, registry)
    return agents


def _apply(state: EngagementState, update: dict) -> None:
    """Apply a node's return value to the state, honoring list reducers."""
    for key, value in update.items():
        if key in ("findings", "commands", "messages") and isinstance(value, list):
            state[key] = state.get(key, []) + value
        elif key == "context" and isinstance(value, dict):
            merged = dict(state.get("context", {}))
            merged.update(value)
            state["context"] = merged
        else:
            state[key] = value


class Engine:
    """Runs an engagement to completion (or to the step cap)."""

    def __init__(
        self,
        roe: RulesOfEngagement,
        settings: Settings,
        registry: ToolRegistry | None = None,
        session: Session | None = None,
    ):
        self.roe = roe
        self.settings = settings
        self.registry = _resolve_registry(settings, registry)
        self.agents = _make_agents(roe, settings, self.registry)
        self.session = session or Session()
        for agent in self.agents.values():
            agent.session = self.session

    def _step(self, name: str, state: EngagementState, reason: str = "") -> None:
        """Run one specialist and show the operator what it did."""
        agent = self.agents[name]
        confirmed = name not in ("exploit", "attack") or self._exploitation_confirmed()
        self.session.emit("agent_started", agent=name, reason=reason)
        if not confirmed:
            text = "The operator did not approve this phase, so none of its checks ran."
            update = {
                "findings": [agent.note(
                    state.get("context", {}).get("primary_target", ""),
                    "Vulnerability checks declined by the operator", text,
                )],
                "context": {f"{name}_done": True},
                "messages": [{"role": name, "content": text}],
            }
        else:
            update = agent.act(state)
        _apply(state, update)
        # The reporter's message only says that it is done. A dry run writes no summary.
        text = update["messages"][-1]["content"]
        if name == "reporter":
            text = "" if self.settings.dry_run else update["summary"]
        if text:
            self.session.emit("message", agent=name, text=text)
        self.session.emit("agent_finished", agent=name)

    def _exploitation_confirmed(self) -> bool:
        """A second look before the active checks that the RoE allows, if anyone is there."""
        if not self.roe.allow_exploitation or self.settings.dry_run or self.session.finishing:
            return True
        question = "Recon is done. Run the active vulnerability checks that the RoE allows?"
        if self.settings.attack_mode:
            question = (
                "Recon is done. Start attack mode? A model writes its own shell commands. "
                "The firewall limits them to the scope, but no command is checked first."
            )
        return self.session.confirm("exploitation", question)

    def _end_early(self, state: EngagementState) -> dict:
        """Go to the report at the operator's request, saying what that left out."""
        update: dict = {"next_agent": "reporter", "phase": "report"}
        context = state.get("context", {})
        phases = self.agents["orchestrator"].planner.phases
        left = [phase for phase, flag in phases if not context.get(flag)]
        if left:
            update["findings"] = [self.agents["orchestrator"].note(
                context.get("primary_target", ""), "Ended early by the operator",
                f"These phases did not run: {', '.join(left)}.",
            )]
        return update

    def answer(self, state: EngagementState, text: str) -> None:
        """Answer the operator once the engagement is over."""
        self.agents["orchestrator"].answer_operator(state, text)

    def run(self, objective: str) -> EngagementState:
        state: EngagementState = {
            "objective": objective,
            "phase": "recon",
            "step": 0,
            "findings": [],
            "commands": [],
            "messages": [],
            "context": {},
        }

        orch = self.agents["orchestrator"]
        while True:
            context = state["context"]
            heard, decided = orch.hear_operator(state, self.agents["recon"].open_actions(
                context, context.get("discovered_hosts", []), context.get("services", []),
            ))
            if heard:
                _apply(state, {"context": {
                    "operator_notes": context.get("operator_notes", []) + heard,
                    "operator_decisions": context.get("operator_decisions", {}) | decided,
                }})
            if self.session.finishing:
                _apply(state, self._end_early(state))
            else:
                if not self.settings.dry_run and self.settings.planner == "model":
                    self.session.emit("thinking", agent="orchestrator")
                _apply(state, orch.act(state))
            nxt = state.get("next_agent")

            if nxt == "reporter":
                self._step("reporter", state, orch.planner.reason)
                _apply(state, {"context": {"report_done": True}})
                break

            if nxt in self.agents:
                self._step(nxt, state, orch.planner.reason)

            if state.get("step", 0) > self.settings.max_steps + len(self.agents):
                break  # defensive: never loop unbounded

        return state


def build_graph(roe: RulesOfEngagement, settings: Settings, registry: ToolRegistry | None = None):
    """Build the equivalent LangGraph ``StateGraph`` (requires ``langgraph``)."""
    from langgraph.graph import END, StateGraph

    registry = _resolve_registry(settings, registry)
    agents = _make_agents(roe, settings, registry)
    graph = StateGraph(EngagementState)

    for name, agent in agents.items():
        graph.add_node(name, agent.act)

    graph.set_entry_point("orchestrator")

    def route(state: EngagementState) -> str:
        nxt = state.get("next_agent", "reporter")
        return nxt if nxt in agents else "reporter"

    graph.add_conditional_edges("orchestrator", route,
                                {n: n for n in agents if n != "orchestrator"})
    for name in agents:
        if name not in ("orchestrator", "reporter"):
            graph.add_edge(name, "orchestrator")
    graph.add_edge("reporter", END)

    return graph.compile()
