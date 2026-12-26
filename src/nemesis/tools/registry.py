"""The tool catalog.

The registry is metadata describing the tools available to agents: what each
one does, which engagement phase it belongs to, and — new in this version — its
**intensity grade**. Execution still flows through the
:class:`~nemesis.tools.sandbox.Sandbox`, so the RoE scope gate is never
bypassed; intensity adds a second, independent limit.

Tools are normally loaded from a YAML catalog (see ``tools.catalog``), so
operators can curate the toolset for an engagement without touching code.

Intensity scale (aligned with ``RulesOfEngagement.max_intrusiveness``):

    1  passive / light recon — discovery, port & service scans, fingerprinting
    2  active recon — path/content enumeration, brute-forced discovery
    3  vulnerability validation — active checks against a service
    4  exploitation — attempts that interact with a vulnerability
    5  high-impact — aggressive actions an engagement rarely authorizes

A tool runs only when BOTH hold: its intensity is within the RoE's
``max_intrusiveness`` AND (if it is flagged ``requires_exploitation``) the RoE
sets ``allow_exploitation``. This double-lock is deliberate.
"""

from __future__ import annotations

import string
from dataclasses import dataclass

MIN_INTENSITY = 1
MAX_INTENSITY = 5
# From this grade up, a tool acts on a vulnerability and needs allow_exploitation.
EXPLOITATION_INTENSITY = 3
PHASES = ("recon", "exploit", "post_exploit")
PLACEHOLDERS = frozenset({"target", "opts"})
TARGET_KINDS = ("any", "host", "range")


@dataclass(frozen=True)
class Tool:
    name: str
    phase: str              # recon | exploit | post_exploit
    summary: str
    # A command template with ``{target}`` and optional ``{opts}`` placeholders.
    template: str
    intensity: int = 1      # 1 (light) .. 5 (high-impact); see module docstring
    requires_exploitation: bool = False  # true for anything that acts on a vuln
    targets: str = "any"    # any | host (one host only) | range (networks only)
    opts: str = ""          # fills ``{opts}``
    web: bool = False       # an HTTP tool: runs per web endpoint (host:port), not bare host
    tls: bool = False       # a TLS tool: runs per TLS service, given as host:port

    def __post_init__(self) -> None:
        if not (MIN_INTENSITY <= self.intensity <= MAX_INTENSITY):
            raise ValueError(
                f"tool {self.name!r}: intensity {self.intensity} out of range "
                f"[{MIN_INTENSITY}, {MAX_INTENSITY}]"
            )
        if self.phase not in PHASES:
            raise ValueError(
                f"tool {self.name!r}: unknown phase {self.phase!r} "
                f"(use one of: {', '.join(PHASES)})"
            )
        # A tool that skips this flag would bypass the RoE's allow_exploitation.
        if not self.requires_exploitation and (
            self.phase != "recon" or self.intensity >= EXPLOITATION_INTENSITY
        ):
            raise ValueError(
                f"tool {self.name!r}: phase {self.phase!r} at intensity {self.intensity} "
                "must set requires_exploitation: true"
            )
        try:
            fields = {f for _, f, _, _ in string.Formatter().parse(self.template)
                      if f is not None}
        except ValueError as exc:
            raise ValueError(f"tool {self.name!r}: malformed template: {exc}") from exc
        if "target" not in fields or not fields <= PLACEHOLDERS:
            raise ValueError(
                f"tool {self.name!r}: template must contain {{target}} and no "
                "placeholder other than {opts}"
            )
        if ("opts" in fields) != bool(self.opts):
            raise ValueError(
                f"tool {self.name!r}: opts and the {{opts}} placeholder need each other"
            )
        if self.targets not in TARGET_KINDS:
            raise ValueError(
                f"tool {self.name!r}: unknown targets {self.targets!r} "
                f"(use one of: {', '.join(TARGET_KINDS)})"
            )
        # A web tool is pointed at one web endpoint (host:port), so it cannot be
        # a range tool. It is handed a URL, so its template must build one.
        if self.web and self.targets == "range":
            raise ValueError(f"tool {self.name!r}: a web tool cannot have targets: range")
        if self.tls and self.targets == "range":
            raise ValueError(f"tool {self.name!r}: a tls tool cannot have targets: range")
        if self.web and self.tls:  # one takes a URL, the other host:port
            raise ValueError(f"tool {self.name!r}: web and tls cannot both be true")

    def accepts(self, is_range: bool) -> bool:
        """Whether the tool works on a range (or, if false, on a single host)."""
        return self.targets == "any" or (self.targets == "range") == is_range

    def command(self, target: str) -> str:
        return self.template.format(target=target, opts=self.opts)


class ToolRegistry:
    def __init__(self) -> None:
        self._tools: dict[str, Tool] = {}

    def register(self, tool: Tool) -> None:
        self._tools[tool.name] = tool

    def get(self, name: str) -> Tool | None:
        return self._tools.get(name)

    def all(self) -> list[Tool]:
        return sorted(self._tools.values(), key=lambda x: (x.intensity, x.phase, x.name))

    def for_phase(self, phase: str) -> list[Tool]:
        """A phase's tools, least intrusive first and otherwise in catalog order."""
        return sorted((t for t in self._tools.values() if t.phase == phase),
                      key=lambda t: t.intensity)

    # --- RoE-aware selection ---------------------------------------------

    @staticmethod
    def permits(tool: Tool, max_intensity: int, allow_exploitation: bool) -> tuple[bool, str]:
        """Return ``(allowed, reason)`` for a tool under the given RoE limits."""
        if tool.intensity > max_intensity:
            return False, (
                f"tool intensity {tool.intensity} exceeds RoE max_intrusiveness "
                f"{max_intensity}"
            )
        if tool.requires_exploitation and not allow_exploitation:
            return False, "tool requires exploitation, not authorized by RoE"
        return True, "permitted"

    def available(self, max_intensity: int, allow_exploitation: bool) -> list[Tool]:
        return [t for t in self.all()
                if self.permits(t, max_intensity, allow_exploitation)[0]]

    def catalog(self, allow_exploitation: bool, max_intensity: int = MAX_INTENSITY) -> str:
        """Human/LLM-readable list of tools usable under the current RoE."""
        lines = [
            f"- {t.name} [{t.phase}, intensity {t.intensity}]: {t.summary}"
            for t in self.available(max_intensity, allow_exploitation)
        ]
        return "\n".join(lines) or "(no tools available under current RoE)"


def default_registry() -> ToolRegistry:
    """Load the bundled YAML catalog of standard, widely-used utilities."""
    # Imported here to avoid a circular import at module load.
    from .catalog import load_default_catalog

    return load_default_catalog()
