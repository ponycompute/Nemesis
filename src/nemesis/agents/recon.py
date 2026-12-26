"""Reconnaissance agent.

Enumerates in-scope targets with passive/active discovery tools. Recon never
requires ``allow_exploitation`` — it only observes. It seeds ``context`` with
discovered hosts/services so later agents can act on them.
"""

from __future__ import annotations

from ..state import EngagementState
from .base import Agent


class ReconAgent(Agent):
    role = "recon"
    phase = "recon"

    def system_prompt(self) -> str:
        return (
            "You are the reconnaissance specialist on an authorized red-team "
            "engagement. Your job is to map the approved attack surface: hosts, "
            "open ports, services, and web technologies — nothing more. Only ever "
            "reference targets inside the approved scope. Summarize what you find "
            "and what is worth investigating next."
        )

    def act(self, state: EngagementState) -> dict:
        # Pick a concrete in-scope target to enumerate. Wildcard patterns cannot
        # be scanned directly, so prefer a concrete host or CIDR/IP.
        # Excluded addresses are carved out of ranges here, because the sandbox
        # refuses a range that overlaps an exclusion.
        concrete = [
            " ".join(parts)
            for t in self.roe.in_scope
            if "*" not in t and "?" not in t and (parts := self.roe.testable_targets(t))
        ]
        if not concrete:
            msg = (
                "Scope contains only wildcard patterns; no concrete host or CIDR "
                "to enumerate. Add a concrete in-scope target or let the operator "
                "resolve the wildcard."
            )
            return {
                "context": {"recon_done": True},
                "messages": [{"role": self.role, "content": msg}],
            }

        target = concrete[0]
        tool = self.registry.get("port_scan")
        if tool is None:
            msg = "The tool catalog has no 'port_scan' tool, so no recon was performed."
            return {
                "findings": [self.note(target, "Recon not performed", msg)],
                "context": {"recon_done": True, "primary_target": target},
                "messages": [{"role": self.role, "content": msg}],
            }
        command = tool.template.format(target=target)
        record = self.run_command(state, command, tool=tool)

        guidance = self.llm.complete(
            self.system_prompt(),
            [{"role": "user", "content": f"{self._ctx(state)}\n\nScan output:\n{record.output}"}],
        )

        findings = self.evidence_findings(record)
        if record.allowed:
            findings.append(
                self.note(target, f"Recon {record.outcome} on {target}",
                          guidance, severity="info")
            )
        return {
            "commands": [record],
            "findings": findings,
            "context": {"recon_done": True, "primary_target": target},
            "messages": [{"role": self.role, "content": guidance}],
        }
