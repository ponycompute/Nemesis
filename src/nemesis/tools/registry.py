"""A small registry describing the tools available to agents.

The registry is metadata only — it tells an agent which tools exist, what they
do, and which engagement phase they belong to. Execution still flows through the
:class:`~nemesis.tools.sandbox.Sandbox`, so the RoE gate is never bypassed.

Operators extend Nemesis by registering tools here (or loading a YAML catalog);
no agent code needs to change.
"""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class Tool:
    name: str
    phase: str              # recon | exploit | post_exploit
    summary: str
    # A command template with ``{target}`` and optional ``{opts}`` placeholders.
    template: str
    requires_exploitation: bool = False  # true for anything active/intrusive


class ToolRegistry:
    def __init__(self) -> None:
        self._tools: dict[str, Tool] = {}

    def register(self, tool: Tool) -> None:
        self._tools[tool.name] = tool

    def get(self, name: str) -> Tool | None:
        return self._tools.get(name)

    def for_phase(self, phase: str) -> list[Tool]:
        return [t for t in self._tools.values() if t.phase == phase]

    def catalog(self, allow_exploitation: bool) -> str:
        """Human/LLM-readable list of usable tools for the current RoE."""
        lines = []
        for t in sorted(self._tools.values(), key=lambda x: (x.phase, x.name)):
            if t.requires_exploitation and not allow_exploitation:
                continue
            lines.append(f"- {t.name} [{t.phase}]: {t.summary}")
        return "\n".join(lines) or "(no tools available under current RoE)"


def default_registry() -> ToolRegistry:
    """A conservative starter catalog of standard, widely-used utilities.

    These are ordinary network/security utilities; actual execution is still
    scope-gated and sandboxed. Intrusive entries are flagged so they are hidden
    unless the RoE explicitly permits exploitation.
    """
    reg = ToolRegistry()
    for t in [
        Tool("port_scan", "recon", "TCP port/service discovery", "nmap -sV -Pn {target}"),
        Tool("host_discovery", "recon", "Ping/ARP sweep of a subnet", "nmap -sn {target}"),
        Tool("http_fingerprint", "recon", "Identify web server/tech", "whatweb {target}"),
        Tool("dir_enum", "recon", "Enumerate web paths", "ffuf -u http://{target}/FUZZ -w {opts}"),
        Tool("tls_check", "recon", "Inspect TLS configuration", "sslscan {target}"),
        Tool(
            "vuln_scan", "exploit", "Run vulnerability checks against a service",
            "nmap --script vuln {target}", requires_exploitation=True,
        ),
        Tool(
            "web_scan", "exploit", "Scan a web app for known issues",
            "nikto -h {target}", requires_exploitation=True,
        ),
    ]:
        reg.register(t)
    return reg
