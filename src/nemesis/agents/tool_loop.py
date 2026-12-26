"""The per-tool loop shared by the agents that run commands.

Within its phase, an agent repeatedly asks the planner which check to run next,
runs it, and offers the remaining ones again. What the planner can pick from is
built here, from the catalog and the approved scope:

* An action is a catalog tool plus a target. The planner picks one from a list
  and never writes a command or a target, so neither a model nor the tool output
  it reads can introduce either.
* Only tools the RoE permits are offered. The others are recorded once as
  blocked, so the audit log shows what was withheld and why.
* Each action runs at most once, and ``Settings.max_commands`` bounds the run.
* Every action still passes both gates in :meth:`Agent.run_command`.
"""

from __future__ import annotations

from collections import Counter

from ..config import Settings
from ..roe import RulesOfEngagement, Target
from ..state import CommandRecord, EngagementState, Finding
from ..tools.registry import ToolRegistry
from .base import Agent
from .planner import Action, make_planner

_MAX_LISTED = 20
_MAX_ANALYSED = 60_000  # characters of tool output given to the model


class ToolAgent(Agent):
    label = "Checks"  # what a report calls this phase's commands

    def __init__(self, roe: RulesOfEngagement, settings: Settings, registry: ToolRegistry):
        super().__init__(roe, settings, registry)
        self.planner = make_planner(roe, settings, self.llm)

    def scope_targets(self) -> list[tuple[str, bool]]:
        """In-scope entries that can be tested, each with whether it is a range.

        Wildcards name no concrete host. Excluded addresses are carved out of
        ranges here, because the sandbox refuses a range that overlaps one.
        """
        targets = []
        for entry in self.roe.in_scope:
            if "*" in entry or "?" in entry:
                continue
            parts = self.roe.testable_targets(entry)
            if parts:
                parsed = Target.parse(parts[0])
                is_range = len(parts) > 1 or (parsed is not None and parsed.host is None)
                targets.append((" ".join(parts), is_range))
        return targets

    def actions(self, discovered: list[str], permitted: bool = True) -> list[Action]:
        """This phase's actions that the RoE permits (or, if false, withholds).

        The least intrusive tools come first.
        """
        scope = self.scope_targets()
        known = {target for target, _ in scope}
        # A discovered host lies in a range that range-capable tools already cover.
        extra = [h for h in discovered if h not in known]
        found = []
        for tool in self.registry.for_phase(self.phase):
            allowed, _ = self.registry.permits(
                tool, self.roe.max_intrusiveness, self.roe.allow_exploitation
            )
            if allowed != permitted:
                continue
            found += [Action(tool, target) for target, is_range in scope
                      if tool.accepts(is_range)]
            if not tool.accepts(True):
                found += [Action(tool, target) for target in extra]
        return found

    def run_tools(self, state: EngagementState) -> dict:
        """Run this phase's checks and return the state update."""
        records: list[CommandRecord] = []
        discovered = list(state.get("context", {}).get("discovered_hosts", []))
        used = sum(1 for c in state.get("commands", []) if c.allowed)
        ranges = {target for target, is_range in self.scope_targets() if is_range}
        done: set[Action] = set()
        findings: list[Finding] = []
        stopped = ""

        while remaining := [a for a in self.actions(discovered) if a not in done]:
            if used >= self.settings.max_commands:
                stopped = f"the limit of {self.settings.max_commands} commands was reached"
                break
            # The planner sees this phase's results as well as earlier ones.
            seen: EngagementState = {
                **state,
                "commands": state.get("commands", []) + records,
                "findings": state.get("findings", []) + findings,
            }
            action = self.planner.choose_action(seen, self.phase, remaining)
            if action is None:
                stopped = "the planner ended the phase"
                break
            done.add(action)
            record = self.run_command(state, action.command, tool=action.tool)
            records.append(record)
            used += record.allowed
            findings += self.evidence_findings(record)
            if action.target in ranges:  # a single host would only find itself
                discovered += [h for h in record.hosts
                               if h not in discovered and self.roe.is_target_in_scope(h)]

        # One blocked record for each tool the RoE withholds; the gate refuses it.
        withheld = {a.tool.name: a for a in reversed(self.actions(discovered, permitted=False))}
        records += [self.run_command(state, a.command, tool=a.tool)
                    for a in reversed(withheld.values())]

        analysis = self._analyse(state, records, findings)
        findings.append(self._summary(records, analysis))
        if remaining:
            listed = [f"{a.tool.name} on {a.target}" for a in remaining[:_MAX_LISTED]]
            if len(remaining) > _MAX_LISTED:
                listed.append(f"and {len(remaining) - _MAX_LISTED} more")
            findings.append(self.note(
                self._target(), f"{self.label} not run: {len(remaining)}",
                f"Not run because {stopped}: {'; '.join(listed)}.",
            ))
        return {
            "commands": records,
            "findings": findings,
            "context": {
                f"{self.phase}_done": True,
                "primary_target": self._target(),
                "discovered_hosts": discovered,
            },
            "messages": [{"role": self.role, "content": analysis or findings[-1].title}],
        }

    def _target(self) -> str:
        return ", ".join(t for t, _ in self.scope_targets())

    def _analyse(
        self, state: EngagementState, records: list[CommandRecord], findings: list[Finding]
    ) -> str:
        """The model's reading of the output; empty if nothing was observed."""
        ran = [r for r in records if r.executed]
        if not ran:
            return ""
        rated = "\n".join(f"- [{f.severity}] {f.title} ({f.target})" for f in findings)
        share = _MAX_ANALYSED // len(ran)
        output = "\n\n".join(
            f"$ {r.command}\n({r.outcome})\n{r.output[:share]}" for r in ran
        )
        return self.llm.complete(self.system_prompt(), [{
            "role": "user",
            "content": f"{self._ctx(state)}\n\nEvidence:\n{rated or '(none)'}\n\n"
                       f"Tool output:\n{output}",
        }])

    def _summary(self, records: list[CommandRecord], analysis: str) -> Finding:
        """One note on how the phase went, so an incomplete check never reads as clean."""
        outcomes = Counter(r.outcome for r in records)
        title = f"{self.label}: " + (
            ", ".join(f"{n} {outcome}" for outcome, n in outcomes.items())
            or "none available for this scope and catalog"
        )
        if any(r.executed for r in records):
            evidence = [e for r in records for e in r.evidence]
            confirmed = sum(1 for e in evidence if e.status == "confirmed")
            title += f"; {confirmed} confirmed, {len(evidence) - confirmed} suspected"
        lines = [
            f"{r.tool} on {r.target or '(no target)'}: {r.outcome}"
            + (f" ({r.reason})" if r.reason else "") for r in records
        ]
        detail = "; ".join(lines) + "." if lines else "Nothing was tested."
        if not self.scope_targets():
            detail += (
                " The scope has no concrete host or network to test: add one to in_scope, "
                "since a wildcard cannot be scanned."
            )
        if analysis:
            # Commentary: it is kept, but never sets severity.
            detail += f" Model analysis (not evidence): {analysis}"
        return self.note(self._target(), title, detail)
