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
import re
from collections.abc import Iterable
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlsplit

import yaml

IPNetwork = ipaddress.IPv4Network | ipaddress.IPv6Network

_LABEL = r"[a-z0-9_](?:[a-z0-9_-]*[a-z0-9_])?"
# The last label must start with a letter. That keeps range and integer address
# forms ("10.0.0.0-255", "2130706433", "0x7f000001") from passing as hostnames.
_HOSTNAME_RE = re.compile(rf"(?:{_LABEL}\.)*[a-z](?:[a-z0-9_-]*[a-z0-9_])?")


class ScopeError(Exception):
    """Raised when a proposed action falls outside the approved scope."""


@dataclass(frozen=True)
class Target:
    """A target reduced to the one host or network it denotes."""

    raw: str
    host: str | None  # hostname or single address; None for a multi-address network
    net: IPNetwork | None  # None for hostnames

    @classmethod
    def parse(cls, raw: str) -> Target | None:
        """Parse a host, IP, CIDR or URL; None if it is not unambiguously one of those."""
        raw = raw.strip().lower()
        net = _parse_network(raw)
        if net is not None:
            single = net.num_addresses == 1
            return cls(raw, str(net.network_address) if single else None, net)
        if not raw or "\\" in raw or any(c.isspace() for c in raw):
            return None

        has_scheme = "://" in raw
        try:
            parts = urlsplit(raw if has_scheme else f"//{raw}")
            host, _ = parts.hostname, parts.port  # .port raises on a malformed port
        except ValueError:
            return None
        if not host or "@" in parts.netloc:
            return None
        # "host/24" means a whole network to some scanners, not a path.
        if not has_scheme and re.fullmatch(r"/\d+", parts.path):
            return None

        host = host.removesuffix(".")
        net = _parse_network(host)
        if net is not None:
            return cls(raw, str(net.network_address), net)
        return cls(raw, host, None) if _HOSTNAME_RE.fullmatch(host) else None


def _parse_network(text: str) -> IPNetwork | None:
    # ipaddress reads a bare integer string as invalid, and rejects octal-looking octets.
    if "%" in text:
        return None
    try:
        net = ipaddress.ip_network(text, strict=False)
    except ValueError:
        return None
    # Compare IPv4-mapped IPv6 (::ffff:a.b.c.d) as the IPv4 address it reaches.
    if net.version == 6 and net.prefixlen >= 96 and net.network_address.ipv4_mapped:
        return ipaddress.ip_network(
            (net.network_address.ipv4_mapped, net.prefixlen - 96), strict=False
        )
    return net


def subtract_networks(
    networks: Iterable[IPNetwork], excluded: Iterable[IPNetwork]
) -> list[IPNetwork]:
    """``networks`` without any address in ``excluded``."""
    remaining = list(networks)
    for gone in excluded:
        kept: list[IPNetwork] = []
        for net in remaining:
            if net.version != gone.version or not net.overlaps(gone):
                kept.append(net)
            elif gone.subnet_of(net):
                kept.extend(net.address_exclude(gone))
        remaining = kept
    return remaining


# The RoE is the authorization record, so a value of the wrong type is refused
# rather than converted: bool("false") is True, and tuple("a.test") is a list of
# letters that would silently drop an exclusion.


def _entries(data: dict, key: str) -> tuple[str, ...]:
    value = data.get(key)
    if value is None:
        return ()
    if not isinstance(value, (list, tuple)) or not all(
        isinstance(x, str) and x.strip() for x in value
    ):
        raise ScopeError(f"RoE field {key!r} must be a list of non-empty strings")
    return tuple(value)


def _flag(data: dict, key: str) -> bool:
    value = data.get(key, False)
    if not isinstance(value, bool):
        raise ScopeError(f"RoE field {key!r} must be true or false without quotes, got {value!r}")
    return value


def _level(data: dict, key: str) -> int:
    value = data.get(key, 1)
    if type(value) is not int or not 1 <= value <= 5:
        raise ScopeError(f"RoE field {key!r} must be a whole number from 1 to 5, got {value!r}")
    return value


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
        if not isinstance(data, dict):
            raise ScopeError("RoE must be a mapping of fields")
        missing = [k for k in ("engagement", "operator", "in_scope") if not data.get(k)]
        if missing:
            raise ScopeError(f"RoE is missing required fields: {', '.join(missing)}")
        return cls(
            engagement=str(data["engagement"]),
            operator=str(data["operator"]),
            in_scope=_entries(data, "in_scope"),
            out_of_scope=_entries(data, "out_of_scope"),
            allow_exploitation=_flag(data, "allow_exploitation"),
            max_intrusiveness=_level(data, "max_intrusiveness"),
            authorized_at=str(
                data.get("authorized_at", datetime.now(timezone.utc).isoformat())
            ),
            notes=str(data.get("notes", "")),
        )

    # --- scope checks ----------------------------------------------------

    def is_target_in_scope(self, target: str) -> bool:
        """Return True only if all of ``target`` is in scope and none of it is excluded.

        A CIDR target must fit entirely inside one in-scope network and must not
        overlap an excluded one. Anything that cannot be parsed is refused.
        """
        parsed = Target.parse(target)
        if parsed is None or self.is_excluded(target):
            return False
        return any(self._covers(parsed, pat) for pat in self.in_scope)

    def is_excluded(self, target: str) -> bool:
        """True if any part of ``target`` is explicitly out of scope."""
        parsed = Target.parse(target)
        return parsed is not None and any(
            self._excludes(parsed, pat) for pat in self.out_of_scope
        )

    def testable_targets(self, entry: str) -> list[str]:
        """Split an in-scope entry so that excluded addresses are left out.

        Returns ``[entry]`` when nothing has to be removed, and an empty list
        when the exclusions cover all of it.
        """
        parsed = Target.parse(entry)
        if parsed is None or parsed.net is None:
            return [entry]
        excluded = (_parse_network(p.strip().lower()) for p in self.out_of_scope)
        remaining = subtract_networks([parsed.net], (n for n in excluded if n is not None))
        if remaining == [parsed.net]:
            return [entry]
        return [str(net) for net in sorted(remaining)]

    def assert_target(self, target: str) -> None:
        if not self.is_target_in_scope(target):
            raise ScopeError(
                f"Target {target!r} is NOT in the approved scope for "
                f"engagement {self.engagement!r}. Action refused."
            )

    @staticmethod
    def _covers(target: Target, pattern: str) -> bool:
        """True if ``pattern`` contains the whole target."""
        pattern = pattern.strip().lower()
        net = _parse_network(pattern)
        if net is not None:
            return (
                target.net is not None
                and target.net.version == net.version
                and target.net.subnet_of(net)
            )
        if target.host is None:
            return False

        # The host must always match by itself. Matching a glob against a whole
        # URL would let "http://other.test/x.example.com" satisfy "*.example.com".
        rest = pattern.split("://", 1)[-1]
        host_pattern = re.split(r"[:/]", rest, maxsplit=1)[0]
        if not fnmatch.fnmatchcase(target.host, host_pattern):
            return False
        if pattern == host_pattern:
            return True
        full = target.raw if "://" in pattern else target.raw.split("://", 1)[-1]
        return fnmatch.fnmatchcase(full, pattern)

    @classmethod
    def _excludes(cls, target: Target, pattern: str) -> bool:
        """True if ``pattern`` touches any part of the target."""
        pattern = pattern.strip().lower()
        net = _parse_network(pattern)
        if net is not None:
            return (
                target.net is not None
                and target.net.version == net.version
                and target.net.overlaps(net)
            )
        if target.host is None:
            # An address glob ("10.0.0.*") cannot be compared with a network.
            return re.fullmatch(r"[0-9.*?\[\]!-]+", pattern) is not None
        return cls._covers(target, pattern)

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
