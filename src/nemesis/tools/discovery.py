"""Read from tool output which hosts are live and whether a check reached anything.

A range in the scope says where to look, not what is there. Tools that need one
host, such as web scanners, can only run once a sweep of the range has found some.

Only addresses are read. Hostnames in the output come from reverse DNS, which
whoever runs the target's DNS controls.
"""

from __future__ import annotations

import re
import shlex

from ..state import WebService

_HOST = re.compile(r"^Nmap scan report for (?:.* \()?([0-9a-fA-F:.]+)\)?$")
_OPEN = re.compile(r"^\d+/\w+\s+open\s")
# An open TCP port line in a service scan: "3000/tcp open  http  Node.js ...".
_SERVICE = re.compile(r"^(\d+)/tcp\s+open\s+(\S+)")


# These tools exit with status 0 even if they could not connect to the target.
_UNREACHED = {
    "nmap": re.compile(r"^Nmap done: .*\(0 hosts up\)", re.MULTILINE),
    "whatweb": re.compile(r"\AERROR Opening: "),
    "sslscan": re.compile(r"^ERROR: Could not open a connection", re.MULTILINE),
    "nikto": re.compile(r"^\+ 0 host\(s\) tested", re.MULTILINE),
    # Every request failed: the error count equals the number of words.
    "ffuf": re.compile(r"Progress: \[(\d+)/\1\].*:: Errors: \1 ::"),
}


def reached_nothing(command: str, output: str) -> bool:
    """Whether the tool says it found nothing to talk to, so it checked nothing."""
    argv = shlex.split(command)
    pattern = _UNREACHED.get(argv[0].rsplit("/", 1)[-1]) if argv else None
    return bool(pattern and pattern.search(output))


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


def web_services(command: str, stdout: str) -> list[WebService]:
    """HTTP(S) services nmap found open; empty for any other program.

    A service scan (``-sV``) names what each open port speaks. Any port whose
    service nmap calls ``http`` is a web endpoint worth handing to the web tools,
    whatever its number — a web app on :3000 is found the same as one on :80.
    Only the address is read, never a reverse-DNS name (see module docstring).
    """
    argv = shlex.split(command)
    if not argv or argv[0].rsplit("/", 1)[-1] != "nmap":
        return []
    found: dict[WebService, None] = {}
    host = ""
    for line in stdout.splitlines():
        if m := _HOST.match(line):
            host = m.group(1)
        elif host and (m := _SERVICE.match(line)):
            service = m.group(2).lower()
            if "http" in service:
                tls = "https" in service or service.startswith("ssl")
                found[WebService(host=host, port=int(m.group(1)), tls=tls)] = None
    return list(found)
