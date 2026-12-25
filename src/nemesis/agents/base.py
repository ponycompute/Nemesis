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
from ..tools.registry import Tool, ToolRegistry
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
            f"Available tools:\n"
            f"{self.registry.catalog(self.roe.allow_exploitation, self.roe.max_intrusiveness)}\n"
            f"Recent findings:\n{recent or '(none yet)'}"
        )

    def run_command(
        self, state: EngagementState, command: str, tool: Tool | None = None
    ) -> CommandRecord:
        """Execute a command through the sandbox, recording the outcome.

        Two independent gates must pass: the tool's **intensity** must be within
        the RoE's ``max_intrusiveness`` (and its exploitation flag authorized),
        and the command's **target** must be in scope (enforced by the sandbox).
        Either way the attempt is recorded, tagged with the tool and intensity.
        """
        tool_name = tool.name if tool else None
        intensity = tool.intensity if tool else None

        # Gate 1: intensity / exploitation (only when the command came from a tool).
        if tool is not None:
            ok, why = self.registry.permits(
                tool, self.roe.max_intrusiveness, self.roe.allow_exploitation
            )
            if not ok:
                return CommandRecord(
                    agent=self.role, target=",".join(Sandbox.extract_targets(command)),
                    command=command, allowed=False, executed=False,
                    tool=tool_name, intensity=intensity, reason=why,
                )

        # Gate 2: scope (sandbox).
        allowed, reason = self.sandbox.check(command)
        if not allowed:
            return CommandRecord(
                agent=self.role, target=",".join(Sandbox.extract_targets(command)),
                command=command, allowed=False, executed=False,
                tool=tool_name, intensity=intensity, reason=reason,
            )
        try:
            result = self.sandbox.run(command)
        except ScopeError as exc:
            return CommandRecord(
                agent=self.role, target="", command=command,
                allowed=False, executed=False,
                tool=tool_name, intensity=intensity, reason=str(exc),
            )
        return CommandRecord(
            agent=self.role, target=",".join(Sandbox.extract_targets(command)),
            command=command, allowed=True, executed=not self.settings.dry_run,
            tool=tool_name, intensity=intensity,
            exit_code=result.exit_code, output=result.output[:4000],
        )

    def note(self, target: str, title: str, detail: str, severity: str = "info") -> Finding:
        return Finding(
            phase=self.phase, target=target, title=title, detail=detail, severity=severity
        )

    # Subclasses implement the actual step; this base no-op keeps the graph safe.
    def act(self, state: EngagementState) -> dict:
        raise NotImplementedError
