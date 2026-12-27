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

from pydantic import BaseModel, ConfigDict, Field, model_validator

Phase = Literal["recon", "exploit", "attack", "verify", "post_exploit", "report", "done"]
Severity = Literal["info", "low", "medium", "high", "critical"]


class Service(BaseModel):
    """An open HTTP or TLS service a scan reported, so a tool can target its port.

    Frozen so it is hashable and can be de-duplicated. ``host`` is the address a
    scanner printed, never a reverse-DNS name (see ``tools.discovery``).
    """

    model_config = ConfigDict(frozen=True)

    host: str
    port: int
    http: bool = True  # False for TLS around something else, such as ssl/imap
    tls: bool = False  # True for any TLS-wrapped service (https, ssl/http, ssl/imap)


class Evidence(BaseModel):
    """What a tool's output says about one vulnerability (see ``tools.evidence``)."""

    status: Literal["confirmed", "suspected"]
    severity: Severity
    rating: str = ""  # the tool's own rating, verbatim; empty if it gave none
    title: str
    location: str = ""  # host and port, as the tool reported them
    check: str = ""  # the tool's check that produced it
    ids: list[str] = Field(default_factory=list)  # e.g. CVE:CVE-2014-3566
    command: str
    excerpt: str  # the output lines this rests on


class Finding(BaseModel):
    """A single observation produced by an agent.

    Anything above ``info`` must carry confirmed evidence of that severity, so
    no agent can rate an issue that no tool output supports.
    """

    phase: Phase
    target: str
    title: str
    detail: str
    severity: Severity = "info"
    evidence: Evidence | None = None
    created_at: str = Field(default_factory=lambda: datetime.now(timezone.utc).isoformat())

    @model_validator(mode="after")
    def _severity_needs_evidence(self) -> Finding:
        if self.severity != "info" and (
            self.evidence is None
            or self.evidence.status != "confirmed"
            or self.evidence.severity != self.severity
        ):
            raise ValueError(
                f"severity {self.severity!r} needs confirmed evidence of that severity"
            )
        return self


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
    unreachable: bool = False  # the tool ran, but reached no service to check
    output: str = ""
    # The whole output of a free-shell command if ``output`` was cut. Never saved.
    full_output: str = Field(default="", exclude=True, repr=False)
    reason: str = ""  # why it was blocked, or that it ran with the network closed
    evidence: list[Evidence] = Field(default_factory=list)  # drawn from the full output
    hosts: list[str] = Field(default_factory=list)  # live hosts seen, also from the full output
    services: list[Service] = Field(default_factory=list)  # HTTP and TLS services found in it
    started_at: str | None = None  # when the tool was launched; None if it never was
    created_at: str = Field(default_factory=lambda: datetime.now(timezone.utc).isoformat())

    @property
    def printed(self) -> str:
        """Everything the command printed, as far as it is still known."""
        return self.full_output or self.output

    @property
    def when(self) -> str:
        """The command's place in a timeline: its start, or when it was refused."""
        return self.started_at or self.created_at

    @property
    def outcome(self) -> str:
        """What actually happened, in a few words."""
        if not self.allowed:
            return "blocked"
        if not self.executed:
            return "not executed (dry-run)"
        if self.exit_code != 0:
            return f"did not complete (exit code {self.exit_code})"
        if self.unreachable:
            return "reached no service"
        return "completed"


class SkippedCheck(BaseModel):
    """A check that was offered but not run before its phase ended."""

    tool: str
    target: str


class Decision(BaseModel):
    """The operator's answer about a check they asked for during the run."""

    phase: str
    approved: bool


class LogConflict(BaseModel):
    """A passage of the summary that the audit log contradicts."""

    quote: str  # the model's words
    log: str  # what the log says instead


class SummaryCheck(BaseModel):
    """How the summary compares with the audit log (see ``summary_check``)."""

    checked: int = 0
    unmatched: int = 0  # statements that could not be compared
    conflicts: list[LogConflict] = Field(default_factory=list)
    error: str = ""  # why there was no comparison, if there was none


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
    summary: str  # the model's executive summary, also quoted in the report
    summary_check: SummaryCheck | None  # None if there was nothing to compare
    report: str
