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
    ):
        self.roe = roe
        self.settings = settings
        self.registry = _resolve_registry(settings, registry)
        self.agents = _make_agents(roe, settings, self.registry)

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
            _apply(state, orch.act(state))
            nxt = state.get("next_agent")

            if nxt == "reporter":
                _apply(state, self.agents["reporter"].act(state))
                _apply(state, {"context": {"report_done": True}})
                break

            if nxt in self.agents:
                _apply(state, self.agents[nxt].act(state))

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
