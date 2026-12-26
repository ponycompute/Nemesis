"""Connect what an engagement observed: host, then service, then reported issue.

The chain is built from the structured results of executed commands only. Each link
names the tool that reported it, and model text is never read, so nothing here is
a guess about how an attack might continue. In particular:

* An issue hangs off the service it was reported on. That one issue leads to
  another is not something any tool reports, so issues are never linked together.
* ``confirmed`` and ``suspected`` are carried over from the evidence unchanged.
* A host that was scanned by name keeps that name. Otherwise the scanner's address
  is used, never a reverse-DNS name (see ``tools.discovery``).
"""

from __future__ import annotations

import ipaddress
import re
from collections.abc import Iterable
from dataclasses import dataclass, field
from typing import get_args

from .roe import Target
from .state import CommandRecord, Evidence, Severity

_LOCATION = re.compile(r"^(?P<host>.*?)\s*(?P<port>\d+/\w+)?$", re.DOTALL)
_ADDRESS = re.compile(r"\(([0-9a-fA-F:.]+)\)$")  # "name (address)", as nmap prints it
_SEVERITIES = get_args(Severity)


@dataclass
class Issue:
    evidence: Evidence
    tool: str

    @property
    def confirmed(self) -> bool:
        return self.evidence.status == "confirmed"

    @property
    def rank(self) -> int:
        """Higher is worse; every confirmed issue outranks a suspected one."""
        return 1 + _SEVERITIES.index(self.evidence.severity) if self.confirmed else 0


@dataclass
class ServiceNode:
    port: str  # as tools print it, e.g. "443/tcp"; empty for the host itself
    found_by: str
    protocol: str = ""  # empty if no scan identified it as HTTP or TLS
    issues: list[Issue] = field(default_factory=list)


@dataclass
class HostNode:
    name: str
    found_by: str
    services: dict[str, ServiceNode] = field(default_factory=dict)  # by port


def _host_and_port(location: str) -> tuple[str, str]:
    m = _LOCATION.match(location.strip())
    host = m["host"]
    address = _ADDRESS.search(host)
    return (address.group(1) if address else host), m["port"] or ""


def _single_host(command: CommandRecord) -> str:
    """The one host a command was aimed at; empty if it was a range or several."""
    # Several targets are joined with commas, which a URL parser would read as a path.
    parsed = None if "," in command.target else Target.parse(command.target)
    return parsed.host or "" if parsed else ""


def _protocol(http: bool, tls: bool) -> str:
    return ("HTTPS" if tls else "HTTP") if http else "TLS"


def _worst(services: Iterable[ServiceNode]) -> int:
    return max((i.rank for s in services for i in s.issues), default=-1)


def _name_order(name: str) -> tuple:
    try:
        address = ipaddress.ip_address(name)
    except ValueError:
        return (1, 0, 0, name)
    return (0, address.version, int(address), name)


def _port_order(port: str) -> tuple[int, str]:
    number, _, transport = port.partition("/")
    return (int(number or 0), transport)


def build_attack_chain(commands: Iterable[CommandRecord]) -> list[HostNode]:
    """Every host observed, worst first, from ``commands`` in the order they ran."""
    hosts: dict[str, HostNode] = {}

    def service(host: str, port: str, tool: str) -> ServiceNode:
        node = hosts.setdefault(host, HostNode(host, tool))
        return node.services.setdefault(port, ServiceNode(port, tool))

    for c in commands:
        if not c.executed:
            continue
        tool = c.tool or "adhoc"
        aimed_at = _single_host(c)
        for address in c.hosts:
            hosts.setdefault(aimed_at or address, HostNode(aimed_at or address, tool))
        for s in c.services:
            node = service(aimed_at or s.host, f"{s.port}/tcp", tool)
            node.protocol = node.protocol or _protocol(s.http, s.tls)
        for e in c.evidence:
            reported, port = _host_and_port(e.location)
            node = service(aimed_at or reported or c.target, port, tool)
            same = (e.status, e.severity, e.check, e.title)
            if all(same != (i.evidence.status, i.evidence.severity, i.evidence.check,
                            i.evidence.title) for i in node.issues):
                node.issues.append(Issue(e, tool))

    for host in hosts.values():
        for s in host.services.values():
            s.issues.sort(key=lambda i: -i.rank)
        host.services = dict(sorted(
            host.services.items(), key=lambda kv: (-_worst([kv[1]]), _port_order(kv[0]))
        ))
    return sorted(
        hosts.values(), key=lambda h: (-_worst(h.services.values()), _name_order(h.name))
    )
