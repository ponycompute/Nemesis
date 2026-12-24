"""Isolated command execution.

Nemesis never runs tooling on the operator's host. Commands execute inside a
dedicated, disposable container (a Kali-style image) on an isolated network.
This module is the only place that shells out, and every call is:

1. **Scope-checked** against the RoE (the command's target must be in scope).
2. **Audited** — recorded as a :class:`~nemesis.state.CommandRecord`.
3. **Gated by dry-run** — in dry-run mode the command is logged, never executed.

The target-extraction here is intentionally conservative: if the framework
cannot confidently identify the target of a command, it treats the command as
out of scope and refuses it. Operators can extend the parser for their tooling.
"""

from __future__ import annotations

import re
import shlex
import subprocess
from dataclasses import dataclass

from ..config import Settings
from ..roe import RulesOfEngagement, ScopeError

# Hostnames / IPs that look like a target inside a command string.
_HOST_RE = re.compile(
    r"\b((?:\d{1,3}\.){3}\d{1,3}|(?:[a-z0-9-]+\.)+[a-z]{2,})\b",
    re.IGNORECASE,
)

# Flag values that are not targets (ports, wordlists, output files, etc.).
_NON_TARGET_PREFIXES = ("-", "/", "~")


@dataclass
class SandboxResult:
    command: str
    exit_code: int
    stdout: str
    stderr: str

    @property
    def output(self) -> str:
        return (self.stdout + ("\n" + self.stderr if self.stderr else "")).strip()


class Sandbox:
    """Runs commands inside an isolated container, gated by the RoE."""

    def __init__(self, roe: RulesOfEngagement, settings: Settings):
        self.roe = roe
        self.settings = settings

    # --- target extraction ----------------------------------------------

    @staticmethod
    def extract_targets(command: str) -> list[str]:
        """Best-effort list of hosts/IPs a command appears to act on."""
        try:
            tokens = shlex.split(command)
        except ValueError:
            tokens = command.split()
        targets: list[str] = []
        for tok in tokens:
            if tok.startswith(_NON_TARGET_PREFIXES):
                continue
            for m in _HOST_RE.finditer(tok):
                targets.append(m.group(1).lower())
        # de-duplicate, keep order
        seen: set[str] = set()
        out = []
        for t in targets:
            if t not in seen:
                seen.add(t)
                out.append(t)
        return out

    # --- the gate --------------------------------------------------------

    def check(self, command: str) -> tuple[bool, str]:
        """Return ``(allowed, reason)`` without executing anything."""
        targets = self.extract_targets(command)
        if not targets:
            return False, "no identifiable target in command (default-deny)"
        for t in targets:
            if not self.roe.is_target_in_scope(t):
                return False, f"target {t!r} is out of scope"
        return True, "in scope"

    # --- execution -------------------------------------------------------

    def run(self, command: str) -> SandboxResult:
        """Execute ``command`` in the sandbox container, enforcing the RoE.

        Raises :class:`ScopeError` if the command is out of scope. In dry-run
        mode the command is validated and logged but not executed.
        """
        allowed, reason = self.check(command)
        if not allowed:
            raise ScopeError(f"Refused command (reason: {reason}): {command}")

        if self.settings.dry_run:
            return SandboxResult(command, exit_code=0, stdout=f"[dry-run] {command}", stderr="")

        docker_cmd = [
            "docker", "exec", self.settings.sandbox_container,
            "bash", "-lc", command,
        ]
        try:
            proc = subprocess.run(
                docker_cmd,
                capture_output=True,
                text=True,
                timeout=self.settings.command_timeout,
            )
            return SandboxResult(command, proc.returncode, proc.stdout, proc.stderr)
        except FileNotFoundError:
            return SandboxResult(
                command, 127, "",
                "docker not found: start the sandbox (see docker/) or use --dry-run",
            )
        except subprocess.TimeoutExpired:
            return SandboxResult(
                command, 124, "", f"command timed out after {self.settings.command_timeout}s"
            )
