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
* A check the operator asked for and approved goes first, and one they declined is not run.
* Every action still passes both gates in :meth:`Agent.run_command`.
"""

from __future__ import annotations

import ipaddress
from collections import Counter

from ..config import Settings
from ..roe import RulesOfEngagement, Target
from ..state import (
    CommandRecord,
    Decision,
    EngagementState,
    Finding,
    Service,
    SkippedCheck,
)
from ..tools.registry import ToolRegistry
from .base import Agent, quoted
from .planner import Action, make_planner


def endpoint_url(host: str, port: int | None = None, tls: bool = False) -> str:
    """A web endpoint as a URL the HTTP tools can take.

    The default ports are left implicit so ``http://h`` (the port-80 baseline)
    and a discovered ``80/tcp`` name the same endpoint and are not tested twice.
    """
    if "://" in host:  # a scope entry that already carries a scheme
        return host
    scheme = "https" if tls else "http"
    if port is None or port == (443 if tls else 80):
        return f"{scheme}://{host}"
    return f"{scheme}://{host}:{port}"


def tls_endpoint(host: str, port: int | None = None) -> str:
    """A TLS service as the ``host:port`` that TLS tools take.

    Without ``port``, ``host`` is a scope entry: one that names its own port, path
    or scheme is kept, and any other gets port 443. The port is always written
    out, so the scope gate sees it and an exclusion such as ``h:443`` applies.
    """
    if port is None:
        parsed = Target.parse(host)
        if parsed is None or parsed.host is None:
            return host
        try:
            ipaddress.ip_network(host, strict=False)  # its colons and /32 are not a port or path
        except ValueError:
            if ":" in host or "/" in host:
                return host
        host, port = parsed.host, 443
    return f"[{host}]:{port}" if ":" in host else f"{host}:{port}"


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

    def web_endpoints(self, discovered: list[str], services: list[Service]) -> list[str]:
        """Every web endpoint the HTTP tools should test, as in-scope URLs.

        For each in-scope host (and each host found live in a range) there is the
        port-80 baseline, plus every HTTP(S) service a scan reported on it. So a
        web app on a non-standard port — ``:3000``, say — is tested, not missed.
        """
        urls = [endpoint_url(h) for h in self._hosts(discovered)]
        urls += [endpoint_url(s.host, s.port, s.tls) for s in services if s.http]
        return [u for u in dict.fromkeys(urls) if self.roe.is_target_in_scope(u)]

    def tls_endpoints(self, discovered: list[str], services: list[Service]) -> list[str]:
        """Every TLS service the TLS tools should test, as in-scope ``host:port``.

        The port-443 baseline for each host, plus every TLS service a scan reported
        on it: HTTPS on ``:8443``, but also IMAPS or LDAPS.
        """
        found = [tls_endpoint(h) for h in self._hosts(discovered)]
        found += [tls_endpoint(s.host, s.port) for s in services if s.tls]
        return [e for e in dict.fromkeys(found) if self.roe.is_target_in_scope(e)]

    def _hosts(self, discovered: list[str]) -> list[str]:
        """The scope's single hosts, then the live ones found in its ranges."""
        hosts = [t for t, is_range in self.scope_targets() if not is_range]
        return hosts + [h for h in discovered if h not in hosts]

    def actions(
        self,
        discovered: list[str],
        services: list[Service],
        permitted: bool = True,
        phase: str = "",
    ) -> list[Action]:
        """The actions of ``phase`` (or this agent's) that the RoE permits, or withholds.

        The least intrusive tools come first.
        """
        scope = self.scope_targets()
        known = {target for target, _ in scope}
        # A discovered host lies in a range that range-capable tools already cover.
        extra = [h for h in discovered if h not in known]
        web = self.web_endpoints(discovered, services)
        tls = self.tls_endpoints(discovered, services)
        found = []
        for tool in self.registry.for_phase(phase or self.phase):
            allowed, _ = self.registry.permits(
                tool, self.roe.max_intrusiveness, self.roe.allow_exploitation
            )
            if allowed != permitted:
                continue
            if tool.web or tool.tls:
                # One service (host and port) per action, from scan discovery.
                found += [Action(tool, target) for target in (web if tool.web else tls)]
                continue
            found += [Action(tool, target) for target, is_range in scope
                      if tool.accepts(is_range)]
            if not tool.accepts(True):
                found += [Action(tool, target) for target in extra]
        return found

    def open_actions(
        self, context: dict, discovered: list[str], services: list[Service]
    ) -> list[Action]:
        """The permitted actions of every phase that is not over, for the operator to ask for."""
        run_checks = {"recon"} | ({"exploit"} if self.roe.allow_exploitation else set())
        return [
            action for phase, flag in self.planner.phases
            if phase in run_checks and not context.get(flag)
            for action in self.actions(discovered, services, phase=phase)
        ]

    def run_tools(self, state: EngagementState) -> dict:
        """Run this phase's checks and return the state update."""
        records: list[CommandRecord] = []
        context = state.get("context", {})
        discovered = list(context.get("discovered_hosts", []))
        services: list[Service] = list(context.get("services", []))
        used = sum(1 for c in state.get("commands", []) if c.allowed)
        ranges = {target for target, is_range in self.scope_targets() if is_range}
        done: set[Action] = set()
        findings: list[Finding] = []
        stopped = ""

        notes: list[str] = list(context.get("operator_notes", []))
        decisions: dict[str, Decision] = dict(context.get("operator_decisions", {}))

        def left(approved: bool | None = None) -> list[Action]:
            """What has not run, or the part of it with this decision by the operator."""
            verdicts = {command: d.approved for command, d in decisions.items()}
            return [a for a in self.actions(discovered, services) if a not in done
                    and (approved is None or verdicts.get(a.command) is approved)]

        while remaining := [a for a in left() if a not in left(approved=False)]:
            if used >= self.settings.max_commands:
                stopped = f"the limit of {self.settings.max_commands} commands was reached"
                break
            if self.session.finishing:
                stopped = "the operator asked for the report"
                break
            # The planner sees this phase's results as well as earlier ones.
            seen: EngagementState = {
                **state,
                "commands": state.get("commands", []) + records,
                "findings": state.get("findings", []) + findings,
                "context": {**context, "operator_notes": notes},
            }
            heard, decided = self.hear_operator(seen, [
                a for a in self.open_actions(context, discovered, services) if a not in done
            ])
            notes += heard
            decisions |= decided
            if decided:  # what is left to choose from has changed
                continue
            if approved := left(approved=True):
                action, reason = approved[0], "The operator asked for this check."
            else:
                action = self.planner.choose_action(seen, self.phase, remaining)
                reason = self.planner.reason
            if action is None:
                stopped = "the planner ended the phase"
                break
            done.add(action)
            self.session.emit(
                "command_started", agent=self.role, tool=action.tool.name, target=action.target,
                command=action.command, intensity=action.tool.intensity,
                reason=reason,
            )
            record = self.run_command(state, action.command, tool=action.tool)
            self._show(record)
            records.append(record)
            used += record.allowed
            proven = self.evidence_findings(record)
            for f in proven:
                self.session.emit("finding", agent=self.role, severity=f.severity,
                                  title=f.title, target=f.target)
            findings += proven
            if action.target in ranges:  # a single host would only find itself
                discovered += [h for h in record.hosts
                               if h not in discovered and self.roe.is_target_in_scope(h)]
            services += self._new_services(record, action, ranges, services)

        # One blocked record for each tool the RoE withholds; the gate refuses it.
        withheld = {
            a.tool.name: a
            for a in reversed(self.actions(discovered, services, permitted=False))
        }
        records += [self.run_command(state, a.command, tool=a.tool)
                    for a in reversed(withheld.values())]
        for record in records[len(records) - len(withheld):]:
            self._show(record)

        declined = left(approved=False)
        skipped = context.get("skipped", []) + [
            SkippedCheck(tool=a.tool.name, target=a.target) for a in remaining + declined
        ]
        so_far: EngagementState = {
            **state,
            "commands": state.get("commands", []) + records,
            "context": {**context, "skipped": skipped, "operator_notes": notes},
        }
        analysis = self._analyse(so_far, records, findings)
        findings.append(self._summary(records, analysis))
        findings += self.fallback_findings(self.planner)
        for actions, why in ((remaining, stopped), (declined, "the operator declined")):
            if not actions:
                continue
            listed = [f"{a.tool.name} on {a.target}" for a in actions[:_MAX_LISTED]]
            if len(actions) > _MAX_LISTED:
                listed.append(f"and {len(actions) - _MAX_LISTED} more")
            findings.append(self.note(
                self._target(), f"{self.label} not run: {len(actions)}",
                f"Not run because {why}: {'; '.join(listed)}.",
            ))
        return {
            "commands": records,
            "findings": findings,
            "context": {
                f"{self.phase}_done": True,
                "primary_target": self._target(),
                "discovered_hosts": discovered,
                "services": services,
                "skipped": skipped,
                "operator_notes": notes,
                "operator_decisions": decisions,
            },
            "messages": [{"role": self.role, "content": analysis or findings[-1].title}],
        }

    def _new_services(
        self,
        record: CommandRecord,
        action: Action,
        ranges: set[str],
        known: list[Service],
    ) -> list[Service]:
        """Newly discovered, in-scope services from one command's output.

        On a single-host scan the open ports belong to the scanned host, named as
        the scope named it — so a hostname is not replaced by the raw address it
        resolved to, which the scope would not recognise. On a range scan the
        reported address is used and kept only if it is in scope, exactly as a
        live host is (reverse-DNS names are never trusted; see ``tools.discovery``).
        """
        if not record.services:
            return []
        if action.target in ranges:
            seen = [s for s in record.services if self.roe.is_target_in_scope(s.host)]
        else:
            parsed = Target.parse(action.target)
            host = parsed.host if parsed and parsed.host else action.target
            seen = [s.model_copy(update={"host": host}) for s in record.services]
        # Each port is checked against the scope where the endpoints are built.
        return [s for s in dict.fromkeys(seen) if s not in known]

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
        return self.ask(
            f"{self._ctx(state)}\n\nEvidence:\n{rated or '(none)'}\n\n"
            f"Tool output:\n{output}"
        )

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
            detail += f" Model analysis (not evidence):\n\n{quoted(analysis)}\n"
        return self.note(self._target(), title, detail)
