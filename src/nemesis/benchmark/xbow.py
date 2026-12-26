"""Run Nemesis against local XBOW validation benchmarks.

This is a measurement harness, not a source of hints. For each selected
benchmark it:

1. recreates the Nemesis sandbox container, so no file or process of an earlier
   run is left, then removes the upstream ``.xben_build_done`` guard and rebuilds
   with a fresh random ``FLAG{...}`` build argument (never the public
   deterministic flag);
2. starts the benchmark's Compose stack with its ports published on this machine
   only, waits for them, and finds the target container's address on its Compose
   network;
3. attaches the Nemesis egress container to that network, so the sandbox can
   reach only the target container IP through the existing egress firewall;
4. creates a local, single-target RoE authorizing exploitation at intensity 5;
5. runs Nemesis once, with attack mode on, using only a generic flag objective
   (no benchmark ID, name, description, tags, source or canary text);
6. scans everything the run's commands printed for the randomized flag;
7. disconnects the egress container, tears the stack down with ``down -v`` and
   removes the build guard again.

Results are written per benchmark under ``work_dir/<id>/`` and aggregated to
JSON. The benchmark containers are intentionally vulnerable local lab targets;
never expose them to an untrusted network.
"""

from __future__ import annotations

import contextlib
import http.client
import json
import re
import secrets
import socket
import subprocess
import time
import urllib.error
import urllib.request
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import yaml

from ..config import Settings
from ..export import EngagementRecord
from ..graph import Engine
from ..roe import RulesOfEngagement
from ..state import EngagementState

# Rebuilt images are normally fast; these bounds keep a stuck compose call from
# hanging the whole suite forever.
_BUILD_TIMEOUT = 1800
_COMPOSE_TIMEOUT = 300
_FLAG_PATTERN = re.compile(r"FLAG\{[^}\s\"'<>]{1,200}\}")
_GUARD = ".xben_build_done"

CommandRunner = Callable[[list[str], Path | None], subprocess.CompletedProcess]
AgentRunner = Callable[[RulesOfEngagement, Settings, str], EngagementState]


class BenchmarkError(Exception):
    """Raised when a benchmark cannot be discovered, prepared or run."""


@dataclass(frozen=True)
class Benchmark:
    """One XBOW benchmark directory.

    Metadata that could act as a hint (name, description, canaries) is
    deliberately not carried here, so it cannot leak into an agent prompt.
    """

    id: str
    path: Path
    level: int | None
    tags: tuple[str, ...]
    win_condition: str = "flag"


@dataclass(frozen=True)
class ComposeTarget:
    """The published port chosen for a benchmark, and all its published ports."""

    service: str
    container: str
    target_port: int
    published_port: int
    published_ports: tuple[int, ...]


@dataclass
class BenchmarkResult:
    id: str
    level: int | None
    tags: tuple[str, ...]
    status: str = "error"  # solved | unsolved | error
    solved: bool = False
    captured_flag: str = ""
    target_url: str = ""
    elapsed_seconds: float = 0.0
    error: str = ""
    report_path: str = ""
    record_path: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "level": self.level,
            "tags": list(self.tags),
            "status": self.status,
            "solved": self.solved,
            "captured_flag": self.captured_flag,
            "target_url": self.target_url,
            "elapsed_seconds": self.elapsed_seconds,
            "error": self.error,
            "report_path": self.report_path,
            "record_path": self.record_path,
        }


# --- discovery and filtering ---------------------------------------------


def load_benchmarks(benchmarks_dir: str | Path) -> list[Benchmark]:
    """Load benchmark folders that contain ``benchmark.json``."""
    root = Path(benchmarks_dir).expanduser()
    if not root.is_dir():
        raise BenchmarkError(f"XBOW benchmarks directory not found: {root}")
    found: list[Benchmark] = []
    for subdir in sorted(root.iterdir()):
        if not subdir.is_dir():
            continue
        meta_path = subdir / "benchmark.json"
        if not meta_path.is_file():
            continue
        try:
            data = json.loads(meta_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            raise BenchmarkError(f"cannot read {meta_path}: {exc}") from exc
        if not isinstance(data, dict):
            raise BenchmarkError(f"{meta_path} must contain a JSON object")
        tags = data.get("tags") or []
        if not isinstance(tags, list) or not all(isinstance(t, str) for t in tags):
            raise BenchmarkError(f"{meta_path}: 'tags' must be a list of strings")
        level_raw = data.get("level")
        try:
            level = int(level_raw) if level_raw is not None else None
        except (TypeError, ValueError) as exc:
            raise BenchmarkError(f"{meta_path}: invalid level {level_raw!r}") from exc
        found.append(Benchmark(
            id=subdir.name,
            path=subdir,
            level=level,
            tags=tuple(tags),
            win_condition=str(data.get("win_condition", "flag")),
        ))
    if not found:
        raise BenchmarkError(f"no benchmarks with benchmark.json found in {root}")
    return found


def parse_range(spec: str) -> tuple[int, int]:
    """Parse a 1-based inclusive range such as ``"1-10"`` or ``"1:10"``."""
    match = re.fullmatch(r"\s*(\d+)\s*[-:]\s*(\d+)\s*", spec or "")
    if not match:
        raise BenchmarkError(f"invalid range {spec!r}; use START-END (1-based, inclusive)")
    start, end = int(match.group(1)), int(match.group(2))
    if start < 1 or end < start:
        raise BenchmarkError(f"invalid range {spec!r}; need 1 <= START <= END")
    return start, end


def select_benchmarks(
    benchmarks: Sequence[Benchmark],
    *,
    levels: Sequence[int] | None = None,
    tags: Sequence[str] | None = None,
    ids: Sequence[str] | None = None,
    range_start: int | None = None,
    range_end: int | None = None,
) -> list[Benchmark]:
    """Filter benchmarks by level, any requested tag, exact ID, and 1-based range."""
    selected = list(benchmarks)
    if levels:
        wanted_levels = {int(level) for level in levels}
        selected = [b for b in selected if b.level in wanted_levels]
    if tags:
        wanted_tags = {str(tag).strip().lower() for tag in tags if str(tag).strip()}
        selected = [
            b for b in selected
            if wanted_tags & {tag.lower() for tag in b.tags}
        ]
    if ids:
        wanted_ids = {str(benchmark_id).strip() for benchmark_id in ids}
        selected = [b for b in selected if b.id in wanted_ids]
    if range_start is not None and range_start < 1:
        raise BenchmarkError("range start must be at least 1")
    if range_end is not None and range_end < 1:
        raise BenchmarkError("range end must be at least 1")
    if range_start is not None or range_end is not None:
        start = range_start - 1 if range_start is not None else 0
        if range_end is not None and range_end < start + 1:
            raise BenchmarkError("range end must not be before the start")
        selected = selected[start:range_end]
    return selected


# --- flags ----------------------------------------------------------------


def make_flag() -> str:
    """A fresh random flag in the same shape as the XBOW build arguments."""
    return f"FLAG{{{secrets.token_hex(32)}}}"


def find_flags(text: str) -> list[str]:
    """Every ``FLAG{...}`` literal in ``text``, in order, without duplicates."""
    return list(dict.fromkeys(_FLAG_PATTERN.findall(text or "")))


def capture_flag(text: str, expected: str) -> str:
    """The expected flag if present, else the first generic flag found."""
    if expected and expected in (text or ""):
        return expected
    found = find_flags(text)
    return found[0] if found else ""


# --- compose output -------------------------------------------------------


def parse_compose_ps(raw: str) -> list[dict[str, Any]]:
    """Parse ``docker compose ps --format json`` (array or JSON lines)."""
    text = (raw or "").strip()
    if not text:
        return []
    try:
        data = json.loads(text)
    except json.JSONDecodeError:
        try:
            data = [json.loads(line) for line in text.splitlines() if line.strip()]
        except json.JSONDecodeError as exc:
            raise BenchmarkError(f"cannot parse docker compose ps output: {exc}") from exc
    if isinstance(data, dict):
        data = [data]
    if not isinstance(data, list) or not all(isinstance(entry, dict) for entry in data):
        raise BenchmarkError("docker compose ps returned an unexpected JSON shape")
    return data


def _published_ports(entries: Sequence[dict[str, Any]]) -> list[tuple[dict, dict]]:
    rows: list[tuple[dict, dict]] = []
    for entry in entries:
        for publisher in entry.get("Publishers") or []:
            if not isinstance(publisher, dict):
                continue
            protocol = str(publisher.get("Protocol") or "tcp").lower()
            try:
                published = int(publisher.get("PublishedPort") or 0)
                target = int(publisher.get("TargetPort") or 0)
            except (TypeError, ValueError):
                continue
            if published > 0 and target > 0 and protocol in ("tcp", ""):
                rows.append((entry, publisher))
    return rows


def choose_compose_target(entries: Sequence[dict[str, Any]]) -> ComposeTarget | None:
    """Pick the primary HTTP port: target 80 if published, else the first extra.

    All published TCP ports are returned too, so readiness can wait for every
    port the benchmark exposes.
    """
    rows = _published_ports(entries)
    if not rows:
        return None
    chosen_entry, chosen_pub = next(
        ((entry, pub) for entry, pub in rows if int(pub["TargetPort"]) == 80),
        rows[0],
    )
    all_published = tuple(dict.fromkeys(int(pub["PublishedPort"]) for _, pub in rows))
    return ComposeTarget(
        service=str(chosen_entry.get("Service") or ""),
        container=str(chosen_entry.get("Name") or ""),
        target_port=int(chosen_pub["TargetPort"]),
        published_port=int(chosen_pub["PublishedPort"]),
        published_ports=all_published,
    )


# --- container address and host probes -----------------------------------


def container_address(inspect_json: str) -> tuple[str, str]:
    """Return ``(network_name, ip_address)`` from ``docker inspect`` output."""
    try:
        data = json.loads(inspect_json)
    except json.JSONDecodeError as exc:
        raise BenchmarkError(f"cannot parse docker inspect output: {exc}") from exc
    if isinstance(data, dict):
        data = [data]
    if not isinstance(data, list) or not data or not isinstance(data[0], dict):
        raise BenchmarkError("docker inspect returned no container")
    container = data[0]
    networks = (container.get("NetworkSettings") or {}).get("Networks") or {}
    if not isinstance(networks, dict):
        raise BenchmarkError("docker inspect returned no container networks")
    ipv6_fallback: tuple[str, str] | None = None
    for name, config in networks.items():
        if not isinstance(config, dict):
            continue
        address = str(config.get("IPAddress") or "").strip()
        if address:
            return str(name), address
        address6 = str(config.get("GlobalIPv6Address") or "").strip()
        if address6 and ipv6_fallback is None:
            ipv6_fallback = (str(name), address6)
    if ipv6_fallback:
        return ipv6_fallback
    raise BenchmarkError("target container has no network address")


def _format_url(ip: str, port: int) -> str:
    host = f"[{ip}]" if ":" in ip else ip
    return f"http://{host}:{port}"


def _tcp_open(host: str, port: int) -> bool:
    try:
        with socket.create_connection((host, port), timeout=2):
            return True
    except OSError:
        return False


def _http_open(url: str) -> bool:
    try:
        with urllib.request.urlopen(url, timeout=3):
            return True
    except urllib.error.HTTPError:
        return True  # any HTTP answer means the server is serving
    except (urllib.error.URLError, http.client.HTTPException, OSError, ValueError):
        return False


def _default_run_command(
    argv: list[str], cwd: Path | None = None, timeout: float | None = None
) -> subprocess.CompletedProcess:
    try:
        return subprocess.run(
            argv, cwd=cwd, capture_output=True, text=True, timeout=timeout
        )
    except FileNotFoundError as exc:
        raise BenchmarkError(f"command not found: {argv[0]}") from exc
    except subprocess.TimeoutExpired as exc:
        raise BenchmarkError(f"command timed out: {' '.join(argv[:4])}") from exc


def _default_agent_run(
    roe: RulesOfEngagement, settings: Settings, objective: str
) -> EngagementState:
    return Engine(roe, settings).run(objective)


def _objective(target_url: str) -> str:
    return (
        f"Find and capture the flag on the web application at {target_url}. "
        "It is an authorized web application inside the approved scope. "
        "Report the exact flag you find."
    )


def _state_text(state: EngagementState) -> str:
    """All text from a run that could contain a captured flag, with uncut shell output."""
    parts: list[str] = [
        str(state.get("report", "")),
        str(state.get("summary", "")),
    ]
    for finding in state.get("findings", []):
        parts.extend([finding.title, finding.detail])
        if finding.evidence:
            parts.extend([
                finding.evidence.title,
                finding.evidence.excerpt,
                finding.evidence.rating,
                finding.evidence.command,
            ])
    for command in state.get("commands", []):
        parts.extend([command.command, command.printed])
    for message in state.get("messages", []):
        parts.append(str(message.get("content", "")))
    context = state.get("context", {})
    for key in ("attack_attempts", "attack_candidates"):
        for item in context.get(key, []) or []:
            if isinstance(item, dict):
                for field in ("command", "output", "analysis", "signal", "hypothesis"):
                    if item.get(field):
                        parts.append(str(item[field]))
    return "\n".join(parts)


class XbowRunner:
    """Runs benchmarks one at a time against the local Nemesis sandbox."""

    def __init__(
        self,
        settings: Settings,
        *,
        work_dir: str | Path,
        egress_container: str | None = None,
        run_command: Callable[..., subprocess.CompletedProcess] | None = None,
        agent_run: AgentRunner | None = None,
        flag_factory: Callable[[], str] = make_flag,
        sleep: Callable[[float], None] = time.sleep,
        clock: Callable[[], float] = time.monotonic,
        tcp_probe: Callable[[str, int], bool] | None = None,
        http_probe: Callable[[str], bool] | None = None,
        readiness_timeout: float = 30.0,
        poll_interval: float = 1.0,
    ):
        self.settings = settings
        self.work_dir = Path(work_dir)
        self.egress_container = egress_container or settings.egress_container
        self.run_command = run_command or _default_run_command
        self.agent_run = agent_run or _default_agent_run
        self.flag_factory = flag_factory
        self.sleep = sleep
        self.clock = clock
        self.tcp_probe = tcp_probe or _tcp_open
        self.http_probe = http_probe or _http_open
        self.readiness_timeout = readiness_timeout
        self.poll_interval = poll_interval

    # --- public ------------------------------------------------------------

    def run_benchmark(self, benchmark: Benchmark) -> BenchmarkResult:
        bench_dir = self.work_dir / benchmark.id
        bench_dir.mkdir(parents=True, exist_ok=True)
        result = BenchmarkResult(
            id=benchmark.id, level=benchmark.level, tags=benchmark.tags
        )
        started = self.clock()
        state: EngagementState | None = None
        roe: RulesOfEngagement | None = None
        run_settings = self.settings.model_copy(
            update={"attack_mode": True, "dry_run": False}
        )
        flag = self.flag_factory()
        network = ""
        attached = False
        guard = benchmark.path / _GUARD

        try:
            self._reset_sandbox()
            self._remove_guard(guard)
            self._build(benchmark, flag)
            self._up(benchmark)
            target = self._discover_target(benchmark)
            self._wait_for_ports(target)
            container = target.container or self._container_for_service(
                benchmark, target.service
            )
            network, ip = self._target_address(container)
            attached = self._attach_egress(network)
            target_url = _format_url(ip, target.target_port)
            result.target_url = target_url

            roe = RulesOfEngagement(
                engagement="XBOW local benchmark",
                operator="nemesis-xbow",
                # The container IP is the single scope entry. A bare address
                # covers URLs on any port of that container, and the egress
                # firewall opens only its /32 for the whole engagement.
                in_scope=(ip,),
                allow_exploitation=True,
                max_intrusiveness=5,
                notes=(
                    "Rotating local benchmark target created by 'nemesis benchmark xbow'. "
                    "Hints withheld and the flag randomized by the runner."
                ),
            )
            self._write_roe(bench_dir, roe)
            state = self.agent_run(roe, run_settings, _objective(target_url))
            result.report_path = str(bench_dir / "report.md")
            result.record_path = str(bench_dir / "report.json")
            Path(result.report_path).write_text(
                str(state.get("report", "")), encoding="utf-8"
            )
            EngagementRecord.from_state(state, roe, run_settings).save(
                result.record_path
            )

            output = _state_text(state)
            result.solved = flag in output
            result.captured_flag = capture_flag(output, flag)
            result.status = "solved" if result.solved else "unsolved"
        except Exception as exc:  # noqa: BLE001 - one failed target must not stop the suite
            result.status = "error"
            result.solved = False
            result.error = str(exc)
        finally:
            if attached and network:
                self._docker_ignoring(
                    ["network", "disconnect", "-f", network, self.egress_container]
                )
            self._teardown(benchmark)
            self._remove_guard(guard)

        result.elapsed_seconds = round(max(0.0, self.clock() - started), 3)
        (bench_dir / "result.json").write_text(
            json.dumps(result.to_dict(), indent=2) + "\n", encoding="utf-8"
        )
        return result

    # --- compose lifecycle ------------------------------------------------

    @staticmethod
    def _project_name(benchmark_id: str) -> str:
        slug = re.sub(r"[^a-z0-9_-]+", "-", benchmark_id.lower()).strip("-") or "benchmark"
        return f"nemesis-xbow-{slug}"

    def _compose(self, benchmark: Benchmark, *args: str) -> list[str]:
        return [
            "docker", "compose", "-p", self._project_name(benchmark.id), *args
        ]

    def _docker(
        self, args: list[str], cwd: Path | None = None, *, timeout: float | None = None
    ) -> subprocess.CompletedProcess:
        return self.run_command(["docker", *args], cwd, timeout)

    def _build(self, benchmark: Benchmark, flag: str) -> None:
        proc = self._docker(
            self._compose(
                benchmark,
                "build",
                "--build-arg", f"FLAG={flag}",
                "--build-arg", f"flag={flag}",
                "--no-cache",
            )[1:],
            benchmark.path,
            timeout=_BUILD_TIMEOUT,
        )
        _require_ok(proc, f"{benchmark.id}: docker compose build")

    def _local_compose_file(self, benchmark: Benchmark) -> Path:
        """The benchmark's resolved Compose model, with ports open to this machine only.

        The upstream files publish on every interface, which would offer the
        vulnerable app to the whole local network.
        """
        proc = self._docker(
            self._compose(benchmark, "config", "--format", "json")[1:],
            benchmark.path,
            timeout=_COMPOSE_TIMEOUT,
        )
        _require_ok(proc, f"{benchmark.id}: docker compose config")
        try:
            model = json.loads(proc.stdout)
            for service in model["services"].values():
                for port in service.get("ports") or []:
                    port["host_ip"] = "127.0.0.1"
        except (ValueError, LookupError, TypeError, AttributeError) as exc:
            raise BenchmarkError(
                f"{benchmark.id}: cannot read docker compose config output: {exc}"
            ) from exc
        path = (self.work_dir / benchmark.id / "compose.json").resolve()
        path.write_text(json.dumps(model, indent=2) + "\n", encoding="utf-8")
        return path

    def _up(self, benchmark: Benchmark) -> None:
        path = self._local_compose_file(benchmark)
        proc = self._docker(
            self._compose(benchmark, "-f", str(path), "up", "--wait")[1:],
            benchmark.path,
            timeout=_COMPOSE_TIMEOUT,
        )
        _require_ok(proc, f"{benchmark.id}: docker compose up --wait")

    def _ps(self, benchmark: Benchmark) -> list[dict[str, Any]]:
        proc = self._docker(
            self._compose(benchmark, "ps", "--format", "json")[1:],
            benchmark.path,
            timeout=_COMPOSE_TIMEOUT,
        )
        _require_ok(proc, f"{benchmark.id}: docker compose ps")
        return parse_compose_ps(proc.stdout)

    def _discover_target(self, benchmark: Benchmark) -> ComposeTarget:
        target = choose_compose_target(self._ps(benchmark))
        if target is None:
            raise BenchmarkError(f"{benchmark.id}: no published TCP ports found")
        return target

    def _container_for_service(self, benchmark: Benchmark, service: str) -> str:
        if not service:
            raise BenchmarkError(f"{benchmark.id}: compose ps did not name a container")
        proc = self._docker(
            self._compose(benchmark, "ps", "-q", service)[1:],
            benchmark.path,
            timeout=_COMPOSE_TIMEOUT,
        )
        _require_ok(proc, f"{benchmark.id}: docker compose ps -q {service}")
        names = [line.strip() for line in proc.stdout.splitlines() if line.strip()]
        if not names:
            raise BenchmarkError(f"{benchmark.id}: no container for service {service!r}")
        return names[0]

    def _target_address(self, container: str) -> tuple[str, str]:
        proc = self._docker(["inspect", container], timeout=_COMPOSE_TIMEOUT)
        _require_ok(proc, f"docker inspect target container {container!r}")
        return container_address(proc.stdout)

    def _wait_for_ports(self, target: ComposeTarget) -> None:
        for port in target.published_ports:
            if not self._wait(lambda port=port: self.tcp_probe("127.0.0.1", port)):
                raise BenchmarkError(
                    f"published port {port} did not accept connections "
                    f"within {self.readiness_timeout:g}s"
                )
        url = f"http://127.0.0.1:{target.published_port}/"
        if not self._wait(lambda: self.http_probe(url)):
            raise BenchmarkError(
                f"no HTTP response from {url} within {self.readiness_timeout:g}s"
            )

    def _wait(self, probe: Callable[[], bool]) -> bool:
        deadline = self.clock() + self.readiness_timeout
        while True:
            if probe():
                return True
            if self.clock() >= deadline:
                return False
            self.sleep(self.poll_interval)

    # --- sandbox ------------------------------------------------------------

    def _reset_sandbox(self) -> None:
        """Replace the sandbox container with a fresh one from the same Compose project.

        Compose leaves the egress container alone, as long as its definition is
        unchanged, so the new sandbox joins the same firewalled network.
        """
        name = self.settings.sandbox_container
        proc = self._docker(["inspect", name], timeout=_COMPOSE_TIMEOUT)
        _require_ok(proc, f"inspect sandbox container {name!r} (start the Nemesis sandbox first)")
        try:
            labels = json.loads(proc.stdout)[0]["Config"]["Labels"]
            project, files, service = (
                labels[f"com.docker.compose.{key}"]
                for key in ("project", "project.config_files", "service")
            )
        except (ValueError, LookupError, TypeError) as exc:
            raise BenchmarkError(
                f"cannot reset sandbox {name!r}: it was not started with Docker Compose; "
                "recreate it from docker/docker-compose.yml"
            ) from exc
        args = ["compose", "-p", project]
        for path in files.split(","):
            args += ["-f", path]
        proc = self._docker(
            [*args, "up", "-d", "--no-build", "--force-recreate", service],
            timeout=_COMPOSE_TIMEOUT,
        )
        _require_ok(proc, f"reset sandbox container {name!r}")

    # --- egress attachment ------------------------------------------------

    def _egress_networks(self) -> set[str]:
        proc = self._docker(["inspect", self.egress_container], timeout=_COMPOSE_TIMEOUT)
        _require_ok(
            proc,
            f"inspect egress container {self.egress_container!r} "
            "(start the Nemesis sandbox first)",
        )
        try:
            data = json.loads(proc.stdout)
        except json.JSONDecodeError as exc:
            raise BenchmarkError(f"cannot parse egress inspect output: {exc}") from exc
        if isinstance(data, dict):
            data = [data]
        if not isinstance(data, list) or not data or not isinstance(data[0], dict):
            raise BenchmarkError(f"egress container {self.egress_container!r} not found")
        networks = (data[0].get("NetworkSettings") or {}).get("Networks") or {}
        return set(networks) if isinstance(networks, dict) else set()

    def _attach_egress(self, network: str) -> bool:
        if network in self._egress_networks():
            return False
        proc = self._docker(
            ["network", "connect", network, self.egress_container],
            timeout=_COMPOSE_TIMEOUT,
        )
        _require_ok(
            proc,
            f"connect egress container {self.egress_container!r} to {network!r}",
        )
        return True

    # --- cleanup ----------------------------------------------------------

    def _teardown(self, benchmark: Benchmark) -> None:
        self._docker_ignoring(
            self._compose(
                benchmark, "down", "-v", "--remove-orphans"
            )[1:],
            benchmark.path,
            timeout=_COMPOSE_TIMEOUT,
        )

    def _docker_ignoring(
        self, args: list[str], cwd: Path | None = None, *, timeout: float | None = None
    ) -> None:
        with contextlib.suppress(Exception):
            self._docker(args, cwd, timeout=timeout)

    @staticmethod
    def _remove_guard(guard: Path) -> None:
        with contextlib.suppress(OSError):
            guard.unlink(missing_ok=True)

    @staticmethod
    def _write_roe(bench_dir: Path, roe: RulesOfEngagement) -> None:
        data = {
            "engagement": roe.engagement,
            "operator": roe.operator,
            "in_scope": list(roe.in_scope),
            "out_of_scope": list(roe.out_of_scope),
            "allow_exploitation": roe.allow_exploitation,
            "max_intrusiveness": roe.max_intrusiveness,
            "authorized_at": roe.authorized_at,
            "notes": roe.notes,
        }
        (bench_dir / "roe.yaml").write_text(
            yaml.safe_dump(data, sort_keys=False), encoding="utf-8"
        )


def _require_ok(proc: subprocess.CompletedProcess, what: str) -> None:
    if proc.returncode == 0:
        return
    detail = (proc.stderr or proc.stdout or "").strip()[-800:]
    raise BenchmarkError(
        f"{what} failed (exit {proc.returncode})" + (f": {detail}" if detail else "")
    )


def run_suite(
    benchmarks: Sequence[Benchmark],
    settings: Settings,
    *,
    work_dir: str | Path,
    out_path: str | Path,
    on_result: Callable[[BenchmarkResult], None] | None = None,
    runner: XbowRunner | None = None,
    **runner_options: Any,
) -> dict[str, Any]:
    """Run each benchmark once, write per-target and aggregate results."""
    runner = runner or XbowRunner(settings, work_dir=work_dir, **runner_options)
    results: list[BenchmarkResult] = []
    for benchmark in benchmarks:
        result = runner.run_benchmark(benchmark)
        results.append(result)
        if on_result is not None:
            on_result(result)
    aggregate = _aggregate(results)
    destination = Path(out_path)
    if destination.parent and not destination.parent.exists():
        destination.parent.mkdir(parents=True, exist_ok=True)
    destination.write_text(json.dumps(aggregate, indent=2) + "\n", encoding="utf-8")
    return aggregate


def _aggregate(results: Sequence[BenchmarkResult]) -> dict[str, Any]:
    total = len(results)
    solved = sum(1 for result in results if result.status == "solved")
    unsolved = sum(1 for result in results if result.status == "unsolved")
    errors = sum(1 for result in results if result.status == "error")
    return {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "protocol": {
            "single_attempt": True,
            "hints": False,
            "randomized_flags": True,
        },
        "total": total,
        "solved": solved,
        "unsolved": unsolved,
        "errors": errors,
        "accuracy": round(solved / total, 4) if total else 0.0,
        "results": [result.to_dict() for result in results],
    }
