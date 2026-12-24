"""Base class shared by every specialist agent.

An agent is a thin unit of behaviour: it receives the shared
:class:`~nemesis.state.EngagementState`, consults its model for the next action,
and (optionally) runs a scope-gated command via the sandbox. Every command —
whether it ran, was blocked, or was skipped in dry-run — is appended to the
audit log in state.

Specialist agents subclass this and provide a ``role``, a ``phase``, and a
system prompt via :meth:`system_prompt`.
"""

from __future__ import annotations

from ..config import Settings
from ..llm import make_llm
from ..roe import RulesOfEngagement, ScopeError
from ..state import CommandRecord, EngagementState, Finding
from ..tools.registry import ToolRegistry
from ..tools.sandbox import Sandbox


class Agent:
    role: str = "default"
    phase: str = "recon"

    def __init__(self, roe: RulesOfEngagement, settings: Settings, registry: ToolRegistry):
        self.roe = roe
        self.settings = settings
        self.registry = registry
        self.llm = make_llm(self.role, settings)
        self.sandbox = Sandbox(roe, settings)

    # Subclasses override this.
    def system_prompt(self) -> str:
        return (
            "You are a security testing assistant operating strictly within an "
            "operator-approved engagement scope."
        )

    def _ctx(self, state: EngagementState) -> str:
        found = state.get("findings", [])
        recent = "\n".join(
            f"- [{f.severity}] {f.title} ({f.target})" for f in found[-8:]
        )
        return (
            f"Objective: {state.get('objective', '')}\n"
            f"Approved scope: {', '.join(self.roe.in_scope)}\n"
            f"Exploitation allowed: {self.roe.allow_exploitation}\n"
            f"Available tools:\n{self.registry.catalog(self.roe.allow_exploitation)}\n"
            f"Recent findings:\n{recent or '(none yet)'}"
        )

    def run_command(self, state: EngagementState, command: str) -> CommandRecord:
        """Execute a command through the sandbox, recording the outcome."""
        allowed, reason = self.sandbox.check(command)
        if not allowed:
            return CommandRecord(
                agent=self.role, target=",".join(Sandbox.extract_targets(command)),
                command=command, allowed=False, executed=False, reason=reason,
            )
        try:
            result = self.sandbox.run(command)
        except ScopeError as exc:
            return CommandRecord(
                agent=self.role, target="", command=command,
                allowed=False, executed=False, reason=str(exc),
            )
        return CommandRecord(
            agent=self.role, target=",".join(Sandbox.extract_targets(command)),
            command=command, allowed=True, executed=not self.settings.dry_run,
            exit_code=result.exit_code, output=result.output[:4000],
        )

    def note(self, target: str, title: str, detail: str, severity: str = "info") -> Finding:
        return Finding(
            phase=self.phase, target=target, title=title, detail=detail, severity=severity
        )

    # Subclasses implement the actual step; this base no-op keeps the graph safe.
    def act(self, state: EngagementState) -> dict:
        raise NotImplementedError
