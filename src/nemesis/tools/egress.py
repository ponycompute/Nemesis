"""Network egress policy for the sandbox.

The scope gate checks what a command *names*. This module limits where its
packets can *go*, so a redirect, a DNS answer or a misbehaving tool cannot take
the sandbox outside the approved scope.

For each command, on the operator's side and outside the sandbox:

1. Hostnames are resolved once. An address that the RoE excludes, or a
   non-public one that no in-scope network covers, refuses the command.
2. The addresses are pinned in the sandbox's ``/etc/hosts``. The sandbox has no
   DNS access, so a tool sees the same answer that was checked.
3. The firewall is replaced with one that allows only those addresses. It goes
   back to denying everything when the command ends.

The firewall lives in the ``egress`` container, whose network namespace the
sandbox shares (see ``docker/docker-compose.yml``). If any of this cannot be
verified or applied, the command does not run.
"""

from __future__ import annotations

import ipaddress
import json
import re
import socket
import subprocess
from collections.abc import Callable, Iterable
from dataclasses import dataclass

from ..config import Settings
from ..roe import IPNetwork, RulesOfEngagement, ScopeError, Target, subtract_networks

_DOCKER_TIMEOUT = 30  # seconds per control command


class EgressError(ScopeError):
    """Raised when a command's network egress cannot be confined to the scope."""


def resolve_host(host: str) -> list[str]:
    """Return every address ``host`` resolves to from the operator's side."""
    try:
        infos = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
    except (OSError, UnicodeError) as exc:
        raise EgressError(f"cannot resolve in-scope host {host!r}: {exc}") from exc
    return list(dict.fromkeys(str(info[4][0]) for info in infos))


@dataclass(frozen=True)
class EgressPolicy:
    """The networks one command may reach, and the hostnames pinned to them."""

    networks: tuple[IPNetwork, ...] = ()
    hosts: tuple[tuple[str, str], ...] = ()  # (address, hostname)

    @classmethod
    def for_targets(
        cls,
        roe: RulesOfEngagement,
        targets: Iterable[str],
        resolve: Callable[[str], list[str]] = resolve_host,
    ) -> EgressPolicy:
        """Open the addresses of one command's targets.

        The scope gate compares names with names and addresses with addresses, so
        it cannot see that an excluded hostname lives at a targeted address. That
        address is closed here. In a range, so is one that an exclusion covers
        only in part (a port or path), because a scan touches every port.
        """
        direct: list[IPNetwork] = []  # targets given as an address or range
        networks: list[IPNetwork] = []
        hosts: list[tuple[str, str]] = []
        for raw in targets:
            roe.assert_target(raw)
            target = Target.parse(raw)
            if target is None or (target.net is None and target.host is None):
                raise EgressError(f"cannot determine the network of target {raw!r}")
            if target.net is not None:
                direct.append(target.net)
                continue
            addresses = resolve(target.host)
            if not addresses:
                raise EgressError(f"in-scope host {target.host!r} has no address")
            for address in addresses:
                resolved = Target.parse(address)
                if resolved is None or resolved.net is None:
                    raise EgressError(f"{target.host!r} resolved to unusable {address!r}")
                _check_resolved(roe, target.host, resolved)
                networks.append(resolved.net)
                hosts.append((str(resolved.net.network_address), target.host))
        if direct:
            ranged = any(net.num_addresses > 1 for net in direct)
            allowed = subtract_networks(direct, _excluded_networks(
                roe, resolve, refuse_wildcards=ranged, whole_hosts_only=not ranged
            ))
            if not allowed:
                raise EgressError("every address of the target belongs to an out_of_scope entry")
            networks = allowed + networks
        return cls(tuple(dict.fromkeys(networks)), tuple(dict.fromkeys(hosts)))

    @classmethod
    def for_scope(
        cls,
        roe: RulesOfEngagement,
        resolve: Callable[[str], list[str]] = resolve_host,
    ) -> EgressPolicy:
        """Open every address in the approved scope, for a free-shell command.

        A free-shell command cannot be parsed for the targets it names, so the
        firewall opens the whole scope instead. Exclusions are carved out; a
        hostname that resolves to an excluded or unapproved non-public address
        refuses the policy, just as it does for a single command. Wildcard
        entries cannot be expanded without DNS and are left closed.

        The firewall filters by address only and nothing else checks a shell
        command, so an exclusion that names a host, port or path closes every
        address it stands for. One that cannot be turned into addresses refuses
        the policy.
        """
        networks: list[IPNetwork] = []
        pinned: list[IPNetwork] = []  # addresses of in-scope hostnames, one per ``hosts`` item
        hosts: list[tuple[str, str]] = []
        for entry in roe.in_scope:
            if "*" in entry or "?" in entry:
                continue
            for part in roe.testable_targets(entry):
                target = Target.parse(part)
                if target is None or (target.net is None and target.host is None):
                    raise EgressError(f"cannot determine the network of scope entry {part!r}")
                if not roe.is_target_in_scope(part):
                    raise EgressError(f"scope entry {part!r} is excluded or not in scope")
                if target.net is not None:
                    networks.append(target.net)
                    continue
                addresses = resolve(target.host)
                if not addresses:
                    raise EgressError(f"in-scope host {target.host!r} has no address")
                for address in addresses:
                    resolved = Target.parse(address)
                    if resolved is None or resolved.net is None:
                        raise EgressError(f"{target.host!r} resolved to unusable {address!r}")
                    _check_resolved(roe, target.host, resolved)
                    pinned.append(resolved.net)
                    hosts.append((str(resolved.net.network_address), target.host))
        if not networks and not pinned:
            return cls()

        excluded = _excluded_networks(roe, resolve, refuse_wildcards=bool(networks))
        for net, (address, host) in zip(pinned, hosts, strict=True):
            if any(net.version == gone.version and net.overlaps(gone) for gone in excluded):
                raise EgressError(
                    f"in-scope host {host!r} shares address {address} with an out_of_scope "
                    "entry; the firewall cannot tell them apart for a free shell"
                )
        networks = subtract_networks(networks, excluded) + pinned
        if not networks:
            raise EgressError("the exclusions cover every address a free shell could reach")
        return cls(tuple(dict.fromkeys(networks)), tuple(dict.fromkeys(hosts)))

    def ruleset(self) -> str:
        """An nftables script that atomically replaces the current policy."""
        accept = []
        for version, family in ((4, "ip"), (6, "ip6")):
            nets = ipaddress.collapse_addresses(n for n in self.networks if n.version == version)
            if elements := ", ".join(str(n) for n in nets):
                accept.append(f"    {family} daddr {{ {elements} }} accept")
        return "\n".join([
            "table inet nemesis",
            "delete table inet nemesis",
            "table inet nemesis {",
            "  chain input {",
            "    type filter hook input priority 0; policy drop;",
            "    ct state established,related accept",
            "  }",
            "  chain output {",
            "    type filter hook output priority 0; policy drop;",
            # Loopback gets no exception: Docker's DNS proxy listens there and
            # would forward lookups for any name.
            *accept,
            "    reject with icmpx type admin-prohibited",
            "  }",
            "  chain forward { type filter hook forward priority 0; policy drop; }",
            "}",
            "",
        ])

    def hosts_file(self) -> str:
        lines = ["127.0.0.1 localhost", *(f"{addr} {name}" for addr, name in self.hosts)]
        return "\n".join(lines) + "\n"


def _excluded_networks(
    roe: RulesOfEngagement,
    resolve: Callable[[str], list[str]],
    *,
    refuse_wildcards: bool,
    whole_hosts_only: bool = False,
) -> list[IPNetwork]:
    """Every address an exclusion stands for, whatever port or path it names.

    With ``whole_hosts_only``, exclusions that name a scheme, port or path are left out.
    """
    excluded: list[IPNetwork] = []
    for entry in roe.out_of_scope:
        target = Target.parse(entry)
        if target is None:
            # An address glob ("10.0.0.*") is already enforced by the scope check.
            # A hostname wildcard could be any address in an approved network.
            if refuse_wildcards and not re.fullmatch(r"[0-9.*?\[\]!-]+", entry.strip()):
                raise EgressError(
                    f"cannot determine the addresses of out_of_scope entry {entry!r}, so an "
                    "approved address or network may contain it; list it by address"
                )
            continue
        if whole_hosts_only and target.raw.removesuffix(".") != target.host:
            continue
        if target.net is not None:
            excluded.append(target.net)
            continue
        try:
            addresses = resolve(target.host)
        except EgressError as exc:
            raise EgressError(
                f"cannot resolve out_of_scope host {target.host!r}, so the command cannot be "
                "kept away from it; list it by address"
            ) from exc
        resolved = [Target.parse(address) for address in addresses]
        if not resolved or any(r is None or r.net is None for r in resolved):
            raise EgressError(
                f"out_of_scope host {target.host!r} has no usable address; list it by address"
            )
        excluded += [r.net for r in resolved]
    return excluded


def _check_resolved(roe: RulesOfEngagement, host: str, resolved: Target) -> None:
    address = str(resolved.net.network_address)
    if roe.is_excluded(address):
        raise EgressError(f"in-scope host {host!r} resolves to excluded address {address}")
    # Whoever controls a target's DNS could point it at the operator's own
    # network, so internal addresses need explicit approval by address.
    if not resolved.net.network_address.is_global and not roe.is_target_in_scope(address):
        raise EgressError(
            f"in-scope host {host!r} resolves to non-public address {address}; "
            "add that address or its network to in_scope if it is authorized"
        )


class EgressGuard:
    """Applies policies to the firewall container the sandbox sits behind."""

    def __init__(self, settings: Settings):
        self.settings = settings

    def verify(self) -> None:
        """Refuse unless the sandbox really is behind the firewall, unprivileged."""
        egress, sandbox = self._inspect(
            self.settings.egress_container, self.settings.sandbox_container
        )
        host = sandbox["HostConfig"]
        confined = (
            host.get("NetworkMode") == f"container:{egress['Id']}"
            and not host.get("Privileged")
            and not host.get("CapAdd")
            and "ALL" in (host.get("CapDrop") or [])
        )
        if not confined:
            raise EgressError(
                f"sandbox {self.settings.sandbox_container!r} is not confined by "
                f"{self.settings.egress_container!r}; recreate both from "
                "docker/docker-compose.yml"
            )

    def apply(self, policy: EgressPolicy) -> None:
        self._in_egress(["tee", "/etc/hosts"], policy.hosts_file())
        self._in_egress(["nft", "-f", "-"], policy.ruleset())

    def close(self) -> None:
        """Return to denying everything."""
        self.apply(EgressPolicy())

    # --- docker -----------------------------------------------------------

    def _inspect(self, *containers: str) -> list[dict]:
        return json.loads(self._docker(["inspect", "--type", "container", *containers]))

    def _in_egress(self, argv: list[str], stdin: str) -> None:
        self._docker(["exec", "-i", self.settings.egress_container, *argv], stdin)

    @staticmethod
    def _docker(args: list[str], stdin: str = "") -> str:
        try:
            proc = subprocess.run(
                ["docker", *args],
                input=stdin, capture_output=True, text=True, timeout=_DOCKER_TIMEOUT,
            )
        except FileNotFoundError as exc:
            raise EgressError(
                "docker not found: start the sandbox (see docker/) or use --dry-run"
            ) from exc
        except subprocess.TimeoutExpired as exc:
            raise EgressError(f"docker {args[0]} timed out") from exc
        if proc.returncode != 0:
            raise EgressError(
                f"docker {args[0]} failed: {proc.stderr.strip()} "
                "(is the sandbox up? see docker/docker-compose.yml)"
            )
        return proc.stdout
