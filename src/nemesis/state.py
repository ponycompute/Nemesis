"""Shared engagement state carried through the agent graph.

LangGraph threads a single state object through every node. Nemesis uses it to
accumulate findings, track the objective, and keep an auditable log of every
command that was proposed and executed — which doubles as the raw material for
the final report.
"""

from __future__ import annotations

import operator
from datetime import datetime, timezone
from typing import Annotated, Any, Literal, TypedDict

from pydantic import BaseModel, Field

Phase = Literal["recon", "exploit", "post_exploit", "report", "done"]


class Finding(BaseModel):
    """A single observation produced by an agent."""

    phase: Phase
    target: str
    title: str
    detail: str
    severity: Literal["info", "low", "medium", "high", "critical"] = "info"
    created_at: str = Field(default_factory=lambda: datetime.now(timezone.utc).isoformat())


class CommandRecord(BaseModel):
    """An audit record of a command the framework considered or ran.

    ``tool`` and ``intensity`` tie each action back to the catalog entry that
    produced it, so the audit log answers "which tool was used, when, and how
    intrusive it was" — the basis for reproducible reports and timeline replay.
    """

    agent: str
    target: str
    command: str
    allowed: bool
    executed: bool
    tool: str | None = None
    intensity: int | None = None
    exit_code: int | None = None
    output: str = ""
    reason: str = ""  # why it was blocked, if it was
    created_at: str = Field(default_factory=lambda: datetime.now(timezone.utc).isoformat())


def _merge_dict(a: dict, b: dict) -> dict:
    out = dict(a)
    out.update(b)
    return out


class EngagementState(TypedDict, total=False):
    """The state object passed between graph nodes.

    ``Annotated[..., operator.add]`` fields are *reducers*: when multiple nodes
    append to them, LangGraph concatenates rather than overwrites.
    """

    objective: str
    phase: Phase
    step: int

    findings: Annotated[list[Finding], operator.add]
    commands: Annotated[list[CommandRecord], operator.add]
    messages: Annotated[list[dict[str, Any]], operator.add]

    # Free-form scratch space shared across agents (e.g. discovered hosts/ports).
    context: Annotated[dict[str, Any], _merge_dict]

    # Set by the orchestrator to route to the next agent.
    next_agent: str
    report: str
