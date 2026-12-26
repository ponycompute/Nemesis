"""Extract evidence of vulnerabilities from tool output.

A finding is only as good as the output behind it, so severity is decided here,
from what a tool actually printed, and never from the fact that a command was
allowed to run or from a model's reading of the output.

The rules are deliberately conservative:

* Output that no parser understands yields no evidence.
* ``confirmed`` means the tool states the target *is* vulnerable. The severity is
  the tool's own rating, or ``low`` if the tool gives none. The exception is
  sslscan, below.
* ``suspected`` means the tool only calls it likely, or states it without having
  proven it. It is always ``info``.

Parsers are keyed by program in :data:`PARSERS`:

* nmap's ``vulns`` library reports an explicit state for each check.
* nikto states most issues as fact because a page matched a signature, so a server
  that answers every request alike "has" hundreds. Only its PUT and DELETE checks
  prove their claim: they upload a file, read it back, and see it gone.
* sslscan reports what it negotiated with the server, not issues, and rates nothing.
  :func:`_parse_sslscan` holds the few settings that are a weakness wherever they are
  found, each with a fixed severity.
"""

from __future__ import annotations

import re
import shlex
from collections.abc import Callable
from datetime import datetime, timezone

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


# "+ [999995] /path: message. See: reference"; versions before 2.6 print no id.
_NIKTO_ITEM = re.compile(r"^\+ (?:\[(\d+)\] )?(.+?)(?: See: (.+))?$")
_NIKTO_TARGET = re.compile(r"^\+ Target (IP|Port): +(\S+)$")
_NIKTO_PROVEN = re.compile(
    r"/nikto-test-\w+\.html: HTTP method "
    r"'(?:PUT' allows clients to save|DELETE' allows clients to delete) files on the web server\."
)
# Checks that test behaviour, but can be wrong: any answer other than 401, 403 or 500,
# such as a rate limit, counts as a successful login.
_NIKTO_PROBED = re.compile(
    r"Default account found for |Blank credentials found at |'shellshock' vulnerability"
    r"|OPTIONSBLEED vulnerability|vulnerable to MS10-070"
)
_NIKTO_CLAIM = re.compile(r"vulnerab", re.IGNORECASE)
_CVE = re.compile(r"CVE-\d{4}-\d{4,}")
# More signature matches than this in one scan are reported as a single item.
MAX_SIGNATURE_MATCHES = 10


def _parse_nikto(command: str, stdout: str) -> list[Evidence]:
    found: list[Evidence] = []
    matched: list[Evidence] = []  # by signature only
    ip = port = ""

    def item(status: str, title: str, excerpt: str, check: str = "", ids: str = "") -> Evidence:
        return Evidence(
            status=status, severity="low" if status == "confirmed" else "info",
            title=title, location=f"{ip} {port}".strip(), check=f"nikto {check}".strip(),
            ids=[f"CVE:{cve}" for cve in dict.fromkeys(_CVE.findall(ids))],
            command=command, excerpt=excerpt[:MAX_EXCERPT],
        )

    def finish() -> None:
        """Add one host's signature matches, or a single item if there are too many."""
        if len(matched) > MAX_SIGNATURE_MATCHES:
            found.append(item(
                "suspected",
                f"{len(matched)} issues matched by signature only; so many suggest that the "
                "server answers every request alike",
                "\n".join(e.excerpt for e in matched),
            ))
        else:
            found.extend(matched)
        matched.clear()

    # Not splitlines(): it also breaks at characters that a target can put in a header,
    # which would let the target write a line of its own.
    for line in stdout.split("\n"):
        if m := _NIKTO_TARGET.match(line):
            if m.group(1) == "IP":
                finish()
                ip, port = m.group(2), ""
            else:
                port = f"{m.group(2)}/tcp"
            continue
        if not (m := _NIKTO_ITEM.match(line)):
            continue
        check, message, refs = m.group(1) or "", m.group(2), m.group(3) or ""
        # The requested path may itself contain words such as "vulnerable".
        text = message.partition(": ")[2] or message
        title = message.rstrip(".")
        if _NIKTO_PROVEN.fullmatch(message):
            found.append(item("confirmed", title, line, check, refs))
        elif _NIKTO_PROBED.search(message):
            found.append(item("suspected", title, line, check, refs))
        elif _NIKTO_CLAIM.search(text) or _CVE.search(refs):
            matched.append(item("suspected", title, line, check, refs))
    finish()
    return found


_SSL_TARGET = re.compile(r"^Testing SSL server (\S+) on port (\d+) using SNI name ")
_SSL_PROTOCOL = re.compile(r"^(SSLv[23]|TLSv1\.[01])\s+enabled$")
_SSL_HEARTBLEED = re.compile(r"^\S+ vulnerable to heartbleed$")
_SSL_CIPHER = re.compile(r"^(?:Preferred|Accepted)\s+\S+\s+(\d+) bits\s+(\S+)")
_SSL_KEY = re.compile(r"^RSA Key Strength:\s+(\d+)$")
_SSL_EXPIRY = re.compile(r"^Not valid after:\s+(.+) GMT$")


def _weak_cipher(name: str, bits: int) -> tuple[str, Severity] | None:
    """What is wrong with a cipher the server accepted, by its OpenSSL or IANA name."""
    if "NULL" in name or bits == 0:
        return "Ciphers without encryption are accepted", "medium"
    if name.startswith(("ADH-", "AECDH-")) or "_anon_" in name:
        return "Ciphers without server authentication are accepted", "medium"
    if bits < 112:
        return "Ciphers with keys shorter than 112 bits are accepted", "medium"
    if "RC4" in name:
        return "RC4 ciphers are accepted", "low"
    if "3DES" in name or "DES-CBC3" in name:
        return "3DES ciphers are accepted", "low"
    return None


def _parse_sslscan(command: str, stdout: str) -> list[Evidence]:
    """Weak TLS settings that sslscan saw the server use.

    ``medium`` means that the connection can go unprotected, and ``low`` that it is
    outdated or badly maintained. Heartbleed, which sslscan proves by reading the
    server's memory, is ``high`` as in nmap's rating of the same test.
    """
    # Not splitlines(), as for nikto. The certificate comes last and its names are printed
    # as they are, line breaks included. So nothing below the heading can pass for a scan
    # result, and only the last expiry date, which follows the names, is sslscan's own.
    lines = [line.strip() for line in stdout.split("\n")]
    heading = "SSL Certificate:"
    at = lines.index(heading) if heading in lines else len(lines)
    scan, certificate = lines[:at], lines[at + 1:]

    location = next(
        (f"{m[1]} {m[2]}/tcp" for line in scan if (m := _SSL_TARGET.match(line))), ""
    )
    seen: dict[tuple[str, Severity], list[str]] = {}  # issue -> the lines that show it
    for line in scan:
        if m := _SSL_PROTOCOL.match(line):
            issue = f"{m[1]} is enabled", "medium" if m[1].startswith("SSL") else "low"
        elif _SSL_HEARTBLEED.match(line):
            issue = "Heartbleed: the server's memory can be read", "high"
        elif not (m := _SSL_CIPHER.match(line)) or not (
            issue := _weak_cipher(m[2], int(m[1]))
        ):
            continue
        seen.setdefault(issue, []).append(line)

    # The key strength is printed before the names, so there the first line is sslscan's own.
    key = next((m for line in certificate if (m := _SSL_KEY.match(line))), None)
    if key and int(key[1]) < 2048:
        seen["The certificate's RSA key is shorter than 2048 bits", "low"] = [key[0]]
    expiry = next((m for line in reversed(certificate) if (m := _SSL_EXPIRY.match(line))), None)
    if expiry and _has_passed(expiry[1]):
        seen["The certificate has expired", "low"] = [expiry[0]]

    return [
        Evidence(
            status="confirmed", severity=severity, title=title, location=location,
            check="sslscan", ids=["CVE:CVE-2014-0160"] if severity == "high" else [],
            command=command, excerpt="\n".join(shown)[:MAX_EXCERPT],
        )
        for (title, severity), shown in seen.items()
    ]


def _has_passed(date: str) -> bool:
    """Whether a UTC time such as ``Jan  1 00:00:00 2016`` is over."""
    try:
        when = datetime.strptime(date, "%b %d %H:%M:%S %Y")
    except ValueError:
        return False
    return when.replace(tzinfo=timezone.utc) < datetime.now(timezone.utc)


PARSERS: dict[str, Callable[[str, str], list[Evidence]]] = {
    "nmap": _parse_nmap, "nikto": _parse_nikto, "sslscan": _parse_sslscan,
}


def extract_evidence(command: str, stdout: str) -> list[Evidence]:
    """Return the evidence in ``stdout``, or nothing if it cannot be judged."""
    argv = shlex.split(command)
    parser = PARSERS.get(argv[0].rsplit("/", 1)[-1]) if argv else None
    return parser(command, stdout) if parser else []
