"""Extract evidence of vulnerabilities from tool output.

A finding is only as good as the output behind it, so severity is decided here,
from what a tool actually printed, and never from the fact that a command was
allowed to run or from a model's reading of the output.

The rules are deliberately conservative:

* Output that no parser understands yields no evidence.
* ``confirmed`` means the tool states the target *is* vulnerable. The severity is
  the tool's own rating, or ``low`` if the tool gives none.
* ``suspected`` means the tool only calls it likely. It is always ``info``.

Parsers are keyed by program in :data:`PARSERS`. Today only nmap has one: its
``vulns`` library reports an explicit state for each check.
"""

from __future__ import annotations

import re
import shlex
from collections.abc import Callable

from ..state import Evidence, Severity

MAX_EXCERPT = 1000

_HOST = re.compile(r"^Nmap scan report for (.+)$")
_PORT = re.compile(r"^(\d+/\w+)\s+\S+")
_SCRIPT = re.compile(r"^\|[ _]([\w.-]+):")
# The library prints headings and entry fields at exactly these depths. Descriptions and check
# results, which may quote the target, are nested deeper and must not match.
_HEADING = re.compile(r"^\|[ _] {2}(NOT )?VULNERABLE:\s*$")
_STATE = re.compile(r"^\|[ _] {4}State: (.+?)\s*$")
_IDS = re.compile(r"^\|[ _] {4}IDs:\s+(.+?)\s*$")
_RISK = re.compile(r"^\|[ _] {4}Risk factor: (.+?)\s*$")
_SCORE = re.compile(r"CVSS(?:v(\d))?\S*: (\d+(?:\.\d+)?)", re.IGNORECASE)

_CONFIRMED = frozenset({"VULNERABLE", "VULNERABLE (DoS)", "VULNERABLE (Exploitable)"})
_SUSPECTED = frozenset({"LIKELY VULNERABLE"})
_RATINGS: dict[str, Severity] = {
    "low": "low", "medium": "medium", "high": "high", "critical": "critical",
}


def _severity(risk: str) -> Severity:
    """Severity of a confirmed issue from nmap's ``Risk factor`` value."""
    scores = {int(v or 2): float(s) for v, s in _SCORE.findall(risk)}
    if scores:
        version = max(scores)
        score = scores[version]
        if score >= 9 and version >= 3:  # CVSS v2 has no "critical" band
            return "critical"
        if score >= 7:
            return "high"
        return "medium" if score >= 4 else "low"
    word = risk.split()[0].lower() if risk else ""
    return _RATINGS.get(word, "low")


def _parse_nmap(command: str, stdout: str) -> list[Evidence]:
    found: list[Evidence] = []
    host = port = script = ""
    in_report = False  # inside a script's "VULNERABLE:" section
    section: list[str] = []  # that section's lines so far

    def finish() -> None:
        """Turn the collected section into evidence, one per ``State:`` line."""
        starts = [i for i, line in enumerate(section) if i and _STATE.match(line)]
        for n, i in enumerate(starts):
            state = _STATE.match(section[i]).group(1)
            if state not in _CONFIRMED | _SUSPECTED:
                continue
            # The title is the line above the state; the next entry's title ends
            # this one.
            end = starts[n + 1] - 1 if n + 1 < len(starts) else len(section)
            entry = [line for line in section[i - 1:end] if line[2:].strip()]
            ids = next((m.group(1) for x in entry if (m := _IDS.match(x))), "")
            risk = next((m.group(1) for x in entry if (m := _RISK.match(x))), "")
            confirmed = state in _CONFIRMED
            found.append(Evidence(
                status="confirmed" if confirmed else "suspected",
                severity=_severity(risk) if confirmed else "info",
                rating=risk,
                title=section[i - 1][2:].strip(),
                location=f"{host} {port}".strip(),
                check=script,
                ids=ids.split(),
                command=command,
                excerpt="\n".join(line[2:].rstrip() for line in entry)[:MAX_EXCERPT],
            ))
        section.clear()

    for line in stdout.splitlines():
        if line.startswith("|") and not _SCRIPT.match(line):
            if m := _HEADING.match(line):
                finish()
                in_report = not m.group(1)
            elif in_report:
                section.append(line)
            continue
        finish()
        in_report = False
        if m := _SCRIPT.match(line):
            script = m.group(1)
        elif m := _HOST.match(line):
            host, port = m.group(1).strip(), ""
        elif m := _PORT.match(line):
            port = m.group(1)
        elif line.startswith("Host script results:"):
            port = ""
    finish()
    return found


PARSERS: dict[str, Callable[[str, str], list[Evidence]]] = {"nmap": _parse_nmap}


def extract_evidence(command: str, stdout: str) -> list[Evidence]:
    """Return the evidence in ``stdout``, or nothing if it cannot be judged."""
    argv = shlex.split(command)
    parser = PARSERS.get(argv[0].rsplit("/", 1)[-1]) if argv else None
    return parser(command, stdout) if parser else []
