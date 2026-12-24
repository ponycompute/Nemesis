"""Rules of Engagement (RoE) and scope enforcement.

This module is the safety backbone of Nemesis. Every autonomous action an agent
proposes is checked against an operator-approved engagement scope *before* it is
allowed to execute. Nemesis is built for authorized security testing only:
nothing runs until a human operator has defined a target scope and accepted the
Rules of Engagement.

Design principles:
- Default-deny. If a target is not explicitly in scope, the action is refused.
- Explicit out-of-scope lists win over in-scope lists.
- The RoE is immutable for the duration of an engagement once accepted.
"""

from __future__ import annotations

import fnmatch
import ipaddress
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path

import yaml


class ScopeError(Exception):
    """Raised when a proposed action falls outside the approved scope."""


@dataclass(frozen=True)
class RulesOfEngagement:
    """An operator-approved engagement definition.

    Attributes:
        engagement: Human-readable name of the engagement/authorization.
        operator: Person who accepted the RoE and owns the authorization.
        in_scope: Hostnames, CIDRs, IPs, or glob patterns that may be tested.
        out_of_scope: Explicit exclusions; these always override ``in_scope``.
        allow_exploitation: Whether active exploitation (beyond recon) is permitted.
        max_intrusiveness: Caps how aggressive actions may be (see Intrusiveness).
        authorized_at: UTC timestamp the RoE was accepted.
        notes: Free-form constraints (time windows, rate limits, contacts).
    """

    engagement: str
    operator: str
    in_scope: tuple[str, ...]
    out_of_scope: tuple[str, ...] = ()
    allow_exploitation: bool = False
    max_intrusiveness: int = 1
    authorized_at: str = field(
        default_factory=lambda: datetime.now(timezone.utc).isoformat()
    )
    notes: str = ""

    # --- loading ---------------------------------------------------------

    @classmethod
    def from_file(cls, path: str | Path) -> RulesOfEngagement:
        data = yaml.safe_load(Path(path).read_text())
        return cls.from_dict(data)

    @classmethod
    def from_dict(cls, data: dict) -> RulesOfEngagement:
        missing = [k for k in ("engagement", "operator", "in_scope") if not data.get(k)]
        if missing:
            raise ScopeError(f"RoE is missing required fields: {', '.join(missing)}")
        return cls(
            engagement=str(data["engagement"]),
            operator=str(data["operator"]),
            in_scope=tuple(str(x) for x in data["in_scope"]),
            out_of_scope=tuple(str(x) for x in data.get("out_of_scope", ())),
            allow_exploitation=bool(data.get("allow_exploitation", False)),
            max_intrusiveness=int(data.get("max_intrusiveness", 1)),
            authorized_at=str(
                data.get("authorized_at", datetime.now(timezone.utc).isoformat())
            ),
            notes=str(data.get("notes", "")),
        )

    # --- scope checks ----------------------------------------------------

    def is_target_in_scope(self, target: str) -> bool:
        """Return True only if ``target`` is explicitly in scope and not excluded."""
        target = target.strip().lower()
        if not target:
            return False
        if any(self._matches(target, pat) for pat in self.out_of_scope):
            return False
        return any(self._matches(target, pat) for pat in self.in_scope)

    def assert_target(self, target: str) -> None:
        if not self.is_target_in_scope(target):
            raise ScopeError(
                f"Target {target!r} is NOT in the approved scope for "
                f"engagement {self.engagement!r}. Action refused."
            )

    @staticmethod
    def _matches(target: str, pattern: str) -> bool:
        pattern = pattern.strip().lower()
        # CIDR / IP match
        try:
            net = ipaddress.ip_network(pattern, strict=False)
            try:
                return ipaddress.ip_address(target) in net
            except ValueError:
                return False
        except ValueError:
            pass
        # hostname / glob match (also matches host inside a URL)
        host = target.split("://", 1)[-1].split("/", 1)[0].split(":", 1)[0]
        return fnmatch.fnmatch(target, pattern) or fnmatch.fnmatch(host, pattern)

    def summary(self) -> str:
        return (
            f"Engagement: {self.engagement}\n"
            f"Operator:   {self.operator}\n"
            f"Authorized: {self.authorized_at}\n"
            f"In scope:   {', '.join(self.in_scope)}\n"
            f"Excluded:   {', '.join(self.out_of_scope) or '(none)'}\n"
            f"Exploitation allowed: {self.allow_exploitation}\n"
            f"Max intrusiveness:    {self.max_intrusiveness}\n"
            f"Notes:      {self.notes or '(none)'}"
        )
