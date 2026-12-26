"""Bundled web attack playbooks, loaded on demand.

Each playbook is one Markdown file with a small YAML front matter header. The
attack loop offers the menu (name, title, one-line summary) to the model and
reads the full body only when that playbook is chosen.

Only web-scoped playbooks belong here: SQL injection, SSTI, IDOR, XSS, SSRF,
file upload and command injection. Phishing, detection evasion, C2 and routing are
deliberately out of scope.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from functools import lru_cache
from importlib import resources

import yaml

from ..state import Severity

_FRONT_MATTER = re.compile(r"\A---\s*\n(.*?)\n---\s*\n(.*)\Z", re.DOTALL)
_SEVERITIES = frozenset({"low", "medium", "high", "critical"})
_REQUIRED = ("name", "title", "summary", "severity")


class PlaybookError(Exception):
    """Raised when a playbook is missing or malformed."""


@dataclass(frozen=True)
class Playbook:
    name: str
    title: str
    summary: str
    severity: Severity
    body: str


def _parse(name: str, text: str) -> Playbook:
    match = _FRONT_MATTER.match(text)
    if not match:
        raise PlaybookError(f"playbook {name!r}: missing YAML front matter")
    try:
        meta = yaml.safe_load(match.group(1))
    except yaml.YAMLError as exc:
        raise PlaybookError(f"playbook {name!r}: invalid YAML front matter: {exc}") from exc
    if not isinstance(meta, dict):
        raise PlaybookError(f"playbook {name!r}: front matter must be a mapping")
    missing = [key for key in _REQUIRED if not meta.get(key)]
    if missing:
        raise PlaybookError(f"playbook {name!r}: missing fields: {', '.join(missing)}")
    severity = str(meta["severity"]).strip().lower()
    if severity not in _SEVERITIES:
        raise PlaybookError(f"playbook {name!r}: invalid severity {severity!r}")
    body = match.group(2).strip()
    if not body:
        raise PlaybookError(f"playbook {name!r}: empty body")
    return Playbook(
        name=str(meta["name"]).strip().lower(),
        title=str(meta["title"]).strip(),
        summary=str(meta["summary"]).strip(),
        severity=severity,  # type: ignore[arg-type]
        body=body,
    )


@lru_cache(maxsize=1)
def _playbooks() -> dict[str, Playbook]:
    found: dict[str, Playbook] = {}
    for entry in sorted(resources.files(__package__).iterdir(), key=lambda p: p.name):
        if not entry.name.endswith(".md"):
            continue
        book = _parse(entry.name, entry.read_text(encoding="utf-8"))
        if book.name in found:
            raise PlaybookError(f"duplicate playbook name {book.name!r}")
        found[book.name] = book
    if not found:
        raise PlaybookError("no playbooks bundled")
    return found


def all_playbooks() -> list[Playbook]:
    """Every bundled playbook, sorted by name."""
    return [book for _, book in sorted(_playbooks().items())]


def load_playbook(name: str) -> Playbook:
    """Read one playbook by name."""
    key = str(name).strip().lower()
    try:
        return _playbooks()[key]
    except KeyError as exc:
        available = ", ".join(sorted(_playbooks()))
        raise PlaybookError(f"unknown playbook {name!r} (available: {available})") from exc


def playbook_menu() -> str:
    """The short menu shown to the model before a playbook is chosen."""
    return "\n".join(
        f"- {book.name}: {book.title} — {book.summary}" for book in all_playbooks()
    )
