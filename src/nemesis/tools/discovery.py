"""Read live hosts out of tool output.

A range in the scope says where to look, not what is there. Tools that need one
host, such as web scanners, can only run once a sweep of the range has found some.

Only addresses are read. Hostnames in the output come from reverse DNS, which
whoever runs the target's DNS controls.
"""

from __future__ import annotations

import re
import shlex

_HOST = re.compile(r"^Nmap scan report for (?:.* \()?([0-9a-fA-F:.]+)\)?$")
_OPEN = re.compile(r"^\d+/\w+\s+open\s")


def live_hosts(command: str, stdout: str) -> list[str]:
    """Addresses that nmap showed to be up; empty for any other program.

    With ``-Pn`` nmap calls every address up, so a port scan only counts a host
    that has an open port.
    """
    argv = shlex.split(command)
    if not argv or argv[0].rsplit("/", 1)[-1] != "nmap":
        return []
    sweep = "-sn" in argv
    found: dict[str, None] = {}
    host = ""
    for line in stdout.splitlines():
        if m := _HOST.match(line):
            host = m.group(1)
        elif host and (line.startswith("Host is up") if sweep else _OPEN.match(line)):
            found[host] = None
    return list(found)
