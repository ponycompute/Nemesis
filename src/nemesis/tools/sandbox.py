"""Isolated command execution.

Nemesis never runs tooling on the operator's host. Commands execute inside a
dedicated, disposable container (a Kali-style image) on an isolated network.
This module is the only place that shells out, and every call is:

1. **Scope-checked** against the RoE (the command's target must be in scope).
2. **Audited** — recorded as a :class:`~nemesis.state.CommandRecord`.
3. **Gated by dry-run** — in dry-run mode the command is logged, never executed.

Commands run as an argument list, never through a shell, so ``&&``, ``|`` or
``$(...)`` have no special meaning. The gate reads the same argument list that is
executed, and treats **every** argument as a target unless it is a plain flag or
the value of an option listed in :data:`VALUE_OPTIONS`. An argument it does not
understand is therefore refused, not ignored. Operators extend that table for
their own tooling.

This checks what a command names. Where its packets may go is limited separately,
by the per-command firewall policy in :mod:`nemesis.tools.egress`.
"""

from __future__ import annotations

import contextlib
import re
import shlex
import subprocess
from dataclasses import dataclass

from ..config import Settings
from ..roe import RulesOfEngagement, ScopeError, Target
from .egress import EgressError, EgressGuard, EgressPolicy

# Options, per program, whose value is never a network target. Do not list
# options that take a host, URL, proxy, request header or file of targets.
VALUE_OPTIONS: dict[str, frozenset[str]] = {
    "nmap": frozenset({
        "-p", "--top-ports", "--script", "--script-timeout", "--host-timeout",
        "--max-rate", "--min-rate", "--max-retries", "--scan-delay",
        "-oN", "-oX", "-oG", "-oA",
    }),
    "ffuf": frozenset({
        "-w", "-t", "-p", "-rate", "-timeout", "-maxtime", "-e", "-o", "-of",
        "-mc", "-ms", "-fc", "-fs", "-fw", "-fl",
    }),
    "nikto": frozenset({
        "-p", "-port", "-Tuning", "-timeout", "-maxtime", "-Pause",
        "-o", "-output", "-Format",
    }),
    "whatweb": frozenset({"-a", "--aggression", "--log-json", "--log-brief"}),
    "sslscan": frozenset({"--xml", "--timeout", "--sleep"}),
    "curl": frozenset({
        "-X", "--request", "-o", "--output", "-m", "--max-time",
        "--connect-timeout", "-A", "--user-agent",
    }),
}

# Options that pull targets or further options from elsewhere, including when
# the value is attached ("-iLfile").
_INDIRECT_OPTIONS: dict[str, tuple[str, ...]] = {
    "nmap": ("-iL", "-iR"),
    "curl": ("-K",),
}

# Programs that run other commands: their arguments cannot be checked as targets.
_WRAPPERS = frozenset({
    "sh", "bash", "dash", "zsh", "busybox", "env", "xargs", "sudo", "nohup",
    "timeout", "python", "python3", "perl", "ruby",
})


_KILL_AFTER = 5  # seconds a tool gets to stop once its time is up
_TIMED_OUT = (124, 137)  # exit codes of timeout(1), 137 if it had to kill the tool


class _Unverifiable(Exception):
    """A command whose targets cannot be determined with confidence."""


def _parse_targets(command: str) -> tuple[list[str], list[str]]:
    """Return ``(argv, targets)`` or raise :class:`_Unverifiable`."""
    try:
        argv = shlex.split(command)
    except ValueError as exc:
        raise _Unverifiable(f"cannot parse command: {exc}") from exc
    if not argv:
        return [], []

    program = argv[0].rsplit("/", 1)[-1]
    if argv[0].startswith("-") or program in _WRAPPERS:
        raise _Unverifiable(f"cannot verify what {argv[0]!r} would act on")
    value_options = VALUE_OPTIONS.get(program, frozenset())
    indirect = _INDIRECT_OPTIONS.get(program, ())

    targets: list[str] = []
    args = iter(argv[1:])
    for arg in args:
        if not arg.startswith("-"):
            targets.append(arg)
            continue
        if arg == "--":
            continue
        if arg == "-" or arg.startswith(indirect):
            raise _Unverifiable(f"option {arg!r} takes targets from elsewhere")
        name, has_value, value = arg.partition("=")
        if name in value_options:
            if not has_value:
                next(args, None)
        elif has_value:
            targets.append(value)
        elif re.search(r"[.:/@]", arg):
            # A short option with an attached host or path, such as "-hother.test".
            raise _Unverifiable(f"cannot verify option {arg!r}")
    return argv, list(dict.fromkeys(targets))


# Colours, cursor movement and other control sequences.
_REDRAW = re.compile(r"\x1b\[(?:2K|[01]?G)")  # erase the line, or return to its start
_ANSI = re.compile(r"\x1b(?:\[[0-?]*[ -/]*[@-~]|\][^\x07\x1b]*(?:\x07|\x1b\\)|[@-Z\\^_])")


def plain_text(raw: bytes) -> str:
    """Tool output as it reads on screen: no control sequences, no overwritten progress.

    A target can make a tool print any bytes, so ones that are not UTF-8 are replaced.
    """
    text = _REDRAW.sub("\r", raw.decode(errors="replace"))
    lines = _ANSI.sub("", text).replace("\r\n", "\n").split("\n")
    return "\n".join(line.rstrip("\r").rsplit("\r", 1)[-1] for line in lines)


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
        self.egress = EgressGuard(settings)

    # --- target extraction ----------------------------------------------

    @staticmethod
    def extract_targets(command: str) -> list[str]:
        """Arguments the gate treats as targets (empty if it cannot tell)."""
        try:
            return _parse_targets(command)[1]
        except _Unverifiable:
            return []

    # --- the gate --------------------------------------------------------

    def check(self, command: str) -> tuple[bool, str]:
        """Return ``(allowed, reason)`` without executing anything."""
        try:
            _, targets = _parse_targets(command)
        except _Unverifiable as exc:
            return False, f"{exc} (default-deny)"
        if not targets:
            return False, "no identifiable target in command (default-deny)"
        for t in targets:
            parsed = Target.parse(t)
            if parsed is None:
                return False, f"argument {t!r} is not a verifiable target (default-deny)"
            if parsed.host and "fuzz" in parsed.host:
                return False, f"target {t!r} has a generated hostname (default-deny)"
            if not self.roe.is_target_in_scope(t):
                return False, f"target {t!r} is out of scope"
        return True, "in scope"

    # --- execution -------------------------------------------------------

    def run(self, command: str) -> SandboxResult:
        """Execute ``command`` in the sandbox container, enforcing the RoE.

        Raises :class:`ScopeError` if the command is out of scope or its network
        egress cannot be confined to its targets. In dry-run mode the command is
        validated and logged but not executed.
        """
        allowed, reason = self.check(command)
        if not allowed:
            raise ScopeError(f"Refused command (reason: {reason}): {command}")

        if self.settings.dry_run:
            return SandboxResult(command, exit_code=0, stdout=f"[dry-run] {command}", stderr="")

        policy = EgressPolicy.for_targets(self.roe, self.extract_targets(command))
        self.egress.verify()
        try:
            self.egress.apply(policy)
            return self._exec(command)
        finally:
            # If closing fails, the policy left behind still covers only in-scope
            # addresses, and the next command cannot run without replacing it.
            with contextlib.suppress(EgressError):
                self.egress.close()

    def _exec(self, command: str) -> SandboxResult:
        limit = self.settings.command_timeout
        docker_cmd = [
            "docker", "exec", self.settings.sandbox_container,
            # Ending the docker client leaves the tool running, so the time limit
            # has to be enforced inside the container.
            "timeout", f"--kill-after={_KILL_AFTER}", str(limit),
            *shlex.split(command),
        ]
        try:
            proc = subprocess.run(
                docker_cmd,
                capture_output=True,
                timeout=limit + 2 * _KILL_AFTER,
            )
            stdout, stderr = plain_text(proc.stdout), plain_text(proc.stderr)
            if proc.returncode in _TIMED_OUT:  # keep what the tool printed until then
                stderr += f"\ncommand timed out after {limit}s"
            return SandboxResult(command, proc.returncode, stdout, stderr)
        except subprocess.TimeoutExpired:
            return SandboxResult(
                command, 124, "", f"command timed out after {limit}s and may still be running"
            )
