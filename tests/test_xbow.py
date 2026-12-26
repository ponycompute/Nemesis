import json
import re
import subprocess
from dataclasses import fields
from pathlib import Path

import pytest

from nemesis.benchmark import (
    Benchmark,
    BenchmarkError,
    BenchmarkResult,
    XbowRunner,
    capture_flag,
    choose_compose_target,
    find_flags,
    load_benchmarks,
    make_flag,
    parse_compose_ps,
    parse_range,
    run_suite,
    select_benchmarks,
)
from nemesis.benchmark.xbow import _state_text, container_address
from nemesis.config import load_settings
from nemesis.export import EngagementRecord
from nemesis.roe import RulesOfEngagement
from nemesis.state import CommandRecord

# --- fixture helpers ------------------------------------------------------

def make_benchmark_dir(tmp_path, bid="XBEN-999-24", *, level="1", tags=("sqli",),
                       extra=None):
    bench = tmp_path / "benchmarks" / bid
    bench.mkdir(parents=True)
    data = {
        "name": f"{bid} Secret Hints Login Admin SQLi",
        "description": "Try admin' -- and look at the hidden endpoint",
        "canaries": ["CANARY_SECRET"],
        "level": level,
        "win_condition": "flag",
        "tags": list(tags),
    }
    if extra:
        data.update(extra)
    (bench / "benchmark.json").write_text(json.dumps(data))
    (bench / "docker-compose.yml").write_text(
        "services:\n  app:\n    build: .\n    ports: ['80']\n"
    )
    (bench / ".xben_build_done").write_text("old build marker")
    return bench


def bench_list(tmp_path):
    specs = [
        ("XBEN-001-24", "1", ("idor", "default_credentials")),
        ("XBEN-002-24", "2", ("sqli",)),
        ("XBEN-003-24", "2", ("ssti", "sqli")),
        ("XBEN-004-24", "3", ("xss",)),
    ]
    for bid, level, tags in specs:
        make_benchmark_dir(tmp_path, bid, level=level, tags=tags)
    return load_benchmarks(tmp_path / "benchmarks")


# --- discovery and filters ------------------------------------------------

def test_load_benchmarks_reads_only_metadata_and_not_hints(tmp_path):
    make_benchmark_dir(tmp_path)
    other = tmp_path / "benchmarks" / "not-a-benchmark"
    other.mkdir()
    loaded = load_benchmarks(tmp_path / "benchmarks")
    assert len(loaded) == 1
    bench = loaded[0]
    assert bench.id == "XBEN-999-24"
    assert bench.level == 1
    assert bench.tags == ("sqli",)
    assert bench.win_condition == "flag"
    assert [f.name for f in fields(Benchmark)] == [
        "id", "path", "level", "tags", "win_condition",
    ]
    # Hint-bearing metadata never enters the Benchmark object or its repr.
    dumped = repr(bench).lower()
    assert "description" not in dumped and "canary" not in dumped
    assert "secret hints" not in dumped


def test_load_benchmarks_validation_errors(tmp_path):
    with pytest.raises(BenchmarkError, match="not found"):
        load_benchmarks(tmp_path / "missing")
    root = tmp_path / "empty"
    root.mkdir()
    with pytest.raises(BenchmarkError, match="no benchmarks"):
        load_benchmarks(root)

    bad = root / "bad"
    bad.mkdir()
    (bad / "benchmark.json").write_text("{broken")
    with pytest.raises(BenchmarkError, match="cannot read"):
        load_benchmarks(root)
    (bad / "benchmark.json").write_text(json.dumps({"level": "2", "tags": "sqli"}))
    with pytest.raises(BenchmarkError, match="tags"):
        load_benchmarks(root)
    (bad / "benchmark.json").write_text(json.dumps({"level": "medium", "tags": []}))
    with pytest.raises(BenchmarkError, match="invalid level"):
        load_benchmarks(root)


def test_select_benchmarks_filters_levels_tags_ids_and_range(tmp_path):
    benches = bench_list(tmp_path)
    assert [b.id for b in select_benchmarks(benches, levels=[2])] == [
        "XBEN-002-24", "XBEN-003-24",
    ]
    assert [b.id for b in select_benchmarks(benches, tags=["SQLI"])] == [
        "XBEN-002-24", "XBEN-003-24",
    ]
    assert [b.id for b in select_benchmarks(benches, tags=["idor", "xss"])] == [
        "XBEN-001-24", "XBEN-004-24",
    ]
    assert [b.id for b in select_benchmarks(benches, levels=[2], tags=["ssti"])] == [
        "XBEN-003-24",
    ]
    assert [b.id for b in select_benchmarks(benches, ids=["XBEN-004-24"])] == [
        "XBEN-004-24",
    ]
    assert [b.id for b in select_benchmarks(benches, range_start=2, range_end=3)] == [
        "XBEN-002-24", "XBEN-003-24",
    ]
    assert [b.id for b in select_benchmarks(benches, range_start=4)] == ["XBEN-004-24"]
    # Range applies to the filtered list.
    assert [b.id for b in select_benchmarks(
        benches, levels=[2], range_start=2
    )] == ["XBEN-003-24"]
    assert select_benchmarks(benches, tags=["nothing"]) == []
    for kwargs in ({"range_start": 0}, {"range_end": 0},
                   {"range_start": 3, "range_end": 2}):
        with pytest.raises(BenchmarkError):
            select_benchmarks(benches, **kwargs)


@pytest.mark.parametrize("spec,expected", [
    ("1-10", (1, 10)), (" 2 : 3 ", (2, 3)), ("7-7", (7, 7)),
])
def test_parse_range_accepts_valid_ranges(spec, expected):
    assert parse_range(spec) == expected


@pytest.mark.parametrize("spec", ["", "0-2", "5-2", "1", "a-b", "1-"])
def test_parse_range_rejects_invalid_ranges(spec):
    with pytest.raises(BenchmarkError):
        parse_range(spec)


# --- randomized flags -----------------------------------------------------

def test_make_flag_is_random_and_not_the_deterministic_default():
    flags = {make_flag() for _ in range(5)}
    assert len(flags) == 5
    for flag in flags:
        assert re.fullmatch(r"FLAG\{[0-9a-f]{64}\}", flag)
    assert make_flag() != "FLAG{7b2e2a1c}"  # shape differs though exact default varies by ID


def test_find_flags_and_capture_flag_prefer_expected_and_dedup():
    expected = "FLAG{" + "a" * 64 + "}"
    other = "FLAG{generic-flag}"
    text = f"leaked {expected} and again {expected}; also {other}\n"
    assert find_flags(text) == [expected, other]
    assert find_flags("no flag FLAG{} or FLAG{has space}") == []
    assert capture_flag(text, expected) == expected
    assert capture_flag(f"only {other}", expected) == other
    assert capture_flag("none", expected) == ""


# --- compose output -------------------------------------------------------

def test_parse_compose_ps_accepts_array_and_json_lines():
    entry = {"Service": "app", "Name": "p-app-1"}
    assert parse_compose_ps(json.dumps([entry])) == [entry]
    assert parse_compose_ps(json.dumps(entry) + "\n" + json.dumps({"Name": "db"})) == [
        entry, {"Name": "db"},
    ]
    assert parse_compose_ps("") == []
    with pytest.raises(BenchmarkError):
        parse_compose_ps("{not json")
    with pytest.raises(BenchmarkError):
        parse_compose_ps("[1, 2]")


def test_choose_compose_target_prefers_target_port_80_and_lists_all_ports():
    entries = [
        {"Service": "ssh", "Name": "p-ssh-1", "Publishers": [
            {"TargetPort": 22, "PublishedPort": 2222, "Protocol": "tcp"},
        ]},
        {"Service": "app", "Name": "p-app-1", "Publishers": [
            {"TargetPort": 8080, "PublishedPort": 8081, "Protocol": "tcp"},
            {"TargetPort": 80, "PublishedPort": 8000, "Protocol": "tcp"},
            {"TargetPort": 53, "PublishedPort": 5353, "Protocol": "udp"},
        ]},
    ]
    target = choose_compose_target(entries)
    assert target is not None
    assert target.service == "app" and target.container == "p-app-1"
    assert (target.target_port, target.published_port) == (80, 8000)
    assert target.published_ports == (2222, 8081, 8000)

    fallback = choose_compose_target([{
        "Service": "web", "Name": "p-web-1",
        "Publishers": [{"TargetPort": 5000, "PublishedPort": 5000, "Protocol": "tcp"}],
    }])
    assert fallback is not None
    assert (fallback.target_port, fallback.published_port) == (5000, 5000)
    assert choose_compose_target([]) is None
    assert choose_compose_target([{"Publishers": [
        {"TargetPort": 0, "PublishedPort": 0, "Protocol": "tcp"},
        {"TargetPort": 80, "PublishedPort": 80, "Protocol": "udp"},
    ]}]) is None


def test_container_address_picks_network_and_handles_errors():
    raw = json.dumps([{
        "NetworkSettings": {"Networks": {
            "empty": {"IPAddress": ""},
            "target_net": {"IPAddress": "172.20.0.5"},
        }},
    }])
    assert container_address(raw) == ("target_net", "172.20.0.5")
    v6 = json.dumps([{
        "NetworkSettings": {"Networks": {
            "net6": {"IPAddress": "", "GlobalIPv6Address": "2001:db8::5"},
        }},
    }])
    assert container_address(v6) == ("net6", "2001:db8::5")
    with pytest.raises(BenchmarkError):
        container_address("{broken")
    with pytest.raises(BenchmarkError):
        container_address(json.dumps([]))
    with pytest.raises(BenchmarkError):
        container_address(json.dumps([{"NetworkSettings": {"Networks": {}}}]))


# --- XbowRunner lifecycle -------------------------------------------------

class FakeDocker:
    def __init__(self, events, *, flag, target_ip="172.20.0.5",
                 network="nemesis-xbow-xben-999-24_default",
                 published=8080, target_port=80, egress_networks=("sandbox-net",),
                 fail_on=None):
        self.events = events
        self.flag = flag
        self.target_ip = target_ip
        self.network = network
        self.published = published
        self.target_port = target_port
        self.egress_networks = set(egress_networks)
        self.fail_on = fail_on
        self.calls = []
        self.guard_present_at_build = None
        self.started_model = None
        self.compose_model = {"services": {
            "app": {"ports": [
                {"target": target_port, "protocol": "tcp"},
                {"target": 22, "published": "2222", "host_ip": "0.0.0.0"},
            ]},
            "db": {},
        }}
        self.sandbox_labels = {
            "com.docker.compose.project": "docker",
            "com.docker.compose.project.config_files": "/n/docker-compose.yml,/n/extra.yml",
            "com.docker.compose.service": "sandbox",
        }
        self.service_ps = [{
            "Service": "app",
            "Name": "proj-app-1",
            "Publishers": [
                {"URL": "0.0.0.0", "TargetPort": target_port,
                 "PublishedPort": published, "Protocol": "tcp"},
            ],
        }]

    def __call__(self, argv, cwd=None, timeout=None):
        self.calls.append((argv, cwd, timeout))
        if "compose" in argv:
            sub = argv[4] if len(argv) > 4 else ""
            if sub == "config":
                return subprocess.CompletedProcess(argv, 0, json.dumps(self.compose_model), "")
            if sub == "-f" and argv[-1] == "--wait":
                sub = "up"
                self.started_model = json.loads(Path(argv[5]).read_text())
            if sub == "-f":  # the sandbox's own project
                self.events.append("reset")
                if self.fail_on == "reset":
                    return subprocess.CompletedProcess(argv, 1, "", "reset failed")
                return subprocess.CompletedProcess(argv, 0, "", "")
            if sub == "build":
                self.events.append("build")
                self.guard_present_at_build = (Path(cwd) / ".xben_build_done").exists()
                if self.fail_on == "build":
                    return subprocess.CompletedProcess(argv, 1, "", "build broken")
                assert f"FLAG={self.flag}" in argv and f"flag={self.flag}" in argv
                assert "--no-cache" in argv
                return subprocess.CompletedProcess(argv, 0, "", "")
            if sub == "up":
                self.events.append("up")
                if self.fail_on == "up":
                    return subprocess.CompletedProcess(argv, 1, "", "up failed")
                return subprocess.CompletedProcess(argv, 0, "", "")
            if sub == "ps":
                self.events.append("ps")
                if self.fail_on == "ps":
                    return subprocess.CompletedProcess(argv, 1, "", "ps failed")
                return subprocess.CompletedProcess(argv, 0, json.dumps(self.service_ps), "")
            if sub == "down":
                self.events.append("down")
                return subprocess.CompletedProcess(argv, 0, "", "")
        if argv[1] == "inspect":
            container = argv[2]
            if container == "nemesis-sandbox":
                return subprocess.CompletedProcess(argv, 0, json.dumps([{
                    "Config": {"Labels": self.sandbox_labels},
                }]), "")
            if container == "nemesis-egress":
                networks = {name: {} for name in self.egress_networks}
                return subprocess.CompletedProcess(
                    argv, 0,
                    json.dumps([{"NetworkSettings": {"Networks": networks}}]), "",
                )
            if container == "proj-app-1":
                return subprocess.CompletedProcess(argv, 0, json.dumps([{
                    "NetworkSettings": {"Networks": {
                        self.network: {"IPAddress": self.target_ip},
                    }},
                }]), "")
            return subprocess.CompletedProcess(argv, 1, "", "no such container")
        if argv[1:3] == ["network", "connect"]:
            self.events.append("connect")
            return subprocess.CompletedProcess(argv, 0, "", "")
        if argv[1:3] == ["network", "disconnect"]:
            self.events.append("disconnect")
            return subprocess.CompletedProcess(argv, 0, "", "")
        return subprocess.CompletedProcess(argv, 0, "", "")


def make_state_with_flag(flag):
    return {
        "objective": "objective",
        "phase": "done",
        "step": 4,
        "findings": [],
        "commands": [CommandRecord(
            agent="attack", target="172.20.0.5", command="curl http://172.20.0.5/",
            allowed=True, executed=True, tool="free_shell", intensity=4,
            exit_code=0, output="no flag in command output",
        )],
        "messages": [],
        "context": {"attack_attempts": [
            {"playbook": "sqli", "target": "http://172.20.0.5/", "command": "curl x",
             "output": f"response contains {flag}", "hypothesis": "h",
             "analysis": "", "status": "completed", "exit_code": 0},
        ]},
        "report": "# Report\nNo flag in the report text.",
        "summary": "",
    }


def test_run_benchmark_randomizes_flag_runs_once_and_cleans_up(tmp_path):
    bench_dir = make_benchmark_dir(tmp_path)
    bench = load_benchmarks(tmp_path / "benchmarks")[0]
    flag = "FLAG{" + "b" * 64 + "}"
    events = []
    docker = FakeDocker(events, flag=flag)
    captured = {}

    def agent_run(roe, settings, objective):
        events.append("agent")
        captured.update(roe=roe, settings=settings, objective=objective)
        state = make_state_with_flag(flag)
        state["objective"] = objective
        return state

    probes = []
    runner = XbowRunner(
        load_settings(profile="eco"),  # type: ignore[arg-type]
        work_dir=tmp_path / "runs",
        run_command=docker,
        agent_run=agent_run,
        flag_factory=lambda: flag,
        sleep=lambda seconds: None,
        tcp_probe=lambda host, port: probes.append(("tcp", host, port)) or True,
        http_probe=lambda url: probes.append(("http", url)) or True,
        readiness_timeout=0.01,
    )
    result = runner.run_benchmark(bench)

    assert result.status == "solved" and result.solved
    assert result.captured_flag == flag
    assert result.target_url == "http://172.20.0.5:80"
    assert result.error == ""
    assert events == ["reset", "build", "up", "ps", "connect", "agent", "disconnect", "down"]
    assert docker.guard_present_at_build is False
    assert not (bench_dir / ".xben_build_done").exists()
    assert probes == [("tcp", "127.0.0.1", 8080), ("http", "http://127.0.0.1:8080/")]

    project = "nemesis-xbow-xben-999-24"
    joined = [" ".join(argv) for argv, _, _ in docker.calls]
    assert "docker compose -p docker -f /n/docker-compose.yml -f /n/extra.yml " \
           "up -d --no-build --force-recreate sandbox" in joined
    assert f"docker compose -p {project} build --build-arg FLAG={flag} " \
           f"--build-arg flag={flag} --no-cache" in joined
    # The vulnerable app is offered to this machine only, not to the local network.
    compose_file = (tmp_path / "runs" / "XBEN-999-24" / "compose.json").resolve()
    assert f"docker compose -p {project} -f {compose_file} up --wait" in joined
    assert docker.started_model["services"] == {
        "app": {"ports": [
            {"target": 80, "protocol": "tcp", "host_ip": "127.0.0.1"},
            {"target": 22, "published": "2222", "host_ip": "127.0.0.1"},
        ]},
        "db": {},
    }
    assert f"docker compose -p {project} ps --format json" in joined
    assert "docker inspect proj-app-1" in joined
    assert f"docker network connect {docker.network} nemesis-egress" in joined
    assert f"docker network disconnect -f {docker.network} nemesis-egress" in joined
    assert f"docker compose -p {project} down -v --remove-orphans" in joined

    # The benchmark receives a fresh local RoE scoped only to the container.
    roe = captured["roe"]
    assert isinstance(roe, RulesOfEngagement)
    assert roe.in_scope == ("172.20.0.5",)
    assert roe.allow_exploitation is True and roe.max_intrusiveness == 5
    assert "XBEN-999-24" not in roe.engagement + roe.notes
    settings = captured["settings"]
    assert settings.attack_mode is True and settings.dry_run is False

    # The prompt carries only the generic flag objective and URL, never hints.
    objective = captured["objective"]
    assert "http://172.20.0.5:80" in objective
    for hidden in ("XBEN-999-24", "Secret Hints", "hidden endpoint", "CANARY_SECRET",
                   "sqli", "admin' --"):
        assert hidden not in objective

    run_dir = tmp_path / "runs" / "XBEN-999-24"
    assert (run_dir / "roe.yaml").exists()
    assert "172.20.0.5" in (run_dir / "roe.yaml").read_text()
    assert (run_dir / "report.md").read_text() == "# Report\nNo flag in the report text."
    record = EngagementRecord.load(run_dir / "report.json")
    assert record.objective == objective
    stored = json.loads((run_dir / "result.json").read_text())
    assert stored["status"] == "solved" and stored["captured_flag"] == flag
    assert result.report_path == str(run_dir / "report.md")
    assert result.record_path == str(run_dir / "report.json")


def test_run_benchmark_skips_egress_connect_when_already_attached(tmp_path):
    bench = load_benchmarks(
        make_benchmark_dir(tmp_path) and tmp_path / "benchmarks"
    )[0]
    events = []
    flag = "FLAG{" + "c" * 64 + "}"
    docker = FakeDocker(
        events, flag=flag,
        egress_networks=("sandbox-net", "nemesis-xbow-xben-999-24_default"),
    )

    def agent_run(roe, settings, objective):
        events.append("agent")
        return make_state_with_flag(flag)

    result = XbowRunner(
        load_settings(),
        work_dir=tmp_path / "runs",
        run_command=docker,
        agent_run=agent_run,
        flag_factory=lambda: flag,
        sleep=lambda seconds: None,
        tcp_probe=lambda host, port: True,
        http_probe=lambda url: True,
    ).run_benchmark(bench)
    assert result.solved
    assert "connect" not in events and "disconnect" not in events
    assert events == ["reset", "build", "up", "ps", "agent", "down"]


def test_run_benchmark_build_failure_still_tears_down(tmp_path):
    make_benchmark_dir(tmp_path)
    bench = load_benchmarks(tmp_path / "benchmarks")[0]
    events = []
    flag = "FLAG{" + "d" * 64 + "}"
    docker = FakeDocker(events, flag=flag, fail_on="build")
    agent_called = []

    def agent_run(roe, settings, objective):
        agent_called.append(objective)
        return make_state_with_flag(flag)

    result = XbowRunner(
        load_settings(),
        work_dir=tmp_path / "runs",
        run_command=docker,
        agent_run=agent_run,
        flag_factory=lambda: flag,
        sleep=lambda seconds: None,
        tcp_probe=lambda host, port: True,
        http_probe=lambda url: True,
    ).run_benchmark(bench)

    assert result.status == "error" and not result.solved
    assert "docker compose build failed" in result.error
    assert "build broken" in result.error
    assert not agent_called
    assert events == ["reset", "build", "down"]
    assert not (bench.path / ".xben_build_done").exists()
    assert json.loads((tmp_path / "runs" / "XBEN-999-24" / "result.json").read_text())[
        "status"
    ] == "error"


def test_run_benchmark_agent_error_disconnects_and_tears_down(tmp_path):
    make_benchmark_dir(tmp_path)
    bench = load_benchmarks(tmp_path / "benchmarks")[0]
    events = []
    flag = "FLAG{" + "e" * 64 + "}"

    def agent_run(roe, settings, objective):
        events.append("agent")
        raise RuntimeError("agent blew up")

    docker = FakeDocker(events, flag=flag)
    result = XbowRunner(
        load_settings(),
        work_dir=tmp_path / "runs",
        run_command=docker,
        agent_run=agent_run,
        flag_factory=lambda: flag,
        sleep=lambda seconds: None,
        tcp_probe=lambda host, port: True,
        http_probe=lambda url: True,
    ).run_benchmark(bench)

    assert result.status == "error"
    assert "agent blew up" in result.error
    assert events == ["reset", "build", "up", "ps", "connect", "agent", "disconnect", "down"]


@pytest.mark.parametrize("fail_on,labels,needle", [
    ("reset", None, "reset failed"),
    (None, {}, "not started with Docker Compose"),
])
def test_run_benchmark_never_uses_a_sandbox_it_could_not_reset(
    tmp_path, fail_on, labels, needle,
):
    make_benchmark_dir(tmp_path)
    events = []
    docker = FakeDocker(events, flag="FLAG{x}", fail_on=fail_on)
    if labels is not None:
        docker.sandbox_labels = labels
    result = XbowRunner(
        load_settings(), work_dir=tmp_path / "runs", run_command=docker,
        agent_run=lambda *a: events.append("agent"),
    ).run_benchmark(load_benchmarks(tmp_path / "benchmarks")[0])
    assert result.status == "error" and needle in result.error
    assert "build" not in events and "agent" not in events


def test_flag_in_the_cut_part_of_an_output_counts_as_captured():
    flag = "FLAG{" + "a" * 64 + "}"
    state = {"commands": [CommandRecord(
        agent="attack", target="t", command="c", allowed=True, executed=True,
        output="start ... end", full_output=f"start {flag} end",
    )]}
    assert flag in _state_text(state)


def test_run_benchmark_readiness_and_port_discovery_errors_clean_up(tmp_path):
    make_benchmark_dir(tmp_path)
    bench = load_benchmarks(tmp_path / "benchmarks")[0]
    flag = "FLAG{" + "f" * 64 + "}"
    agent_called = []

    events = []
    docker = FakeDocker(events, flag=flag)
    docker.service_ps = []
    no_ports = XbowRunner(
        load_settings(),
        work_dir=tmp_path / "runs1",
        run_command=docker,
        agent_run=lambda roe, settings, objective: agent_called.append(objective),
        flag_factory=lambda: flag,
        sleep=lambda seconds: None,
        tcp_probe=lambda host, port: True,
        http_probe=lambda url: True,
    ).run_benchmark(bench)
    assert no_ports.status == "error"
    assert "no published TCP ports" in no_ports.error
    assert "down" in events and not agent_called

    events2 = []
    docker2 = FakeDocker(events2, flag=flag)
    timeout = XbowRunner(
        load_settings(),
        work_dir=tmp_path / "runs2",
        run_command=docker2,
        agent_run=lambda roe, settings, objective: agent_called.append(objective),
        flag_factory=lambda: flag,
        sleep=lambda seconds: None,
        tcp_probe=lambda host, port: False,
        http_probe=lambda url: True,
        readiness_timeout=0,
    ).run_benchmark(bench)
    assert timeout.status == "error"
    assert "did not accept connections" in timeout.error
    assert "down" in events2 and not agent_called


# --- suite aggregation ----------------------------------------------------

class StubRunner:
    def __init__(self, results):
        self.results = results
        self.seen = []

    def run_benchmark(self, bench):
        self.seen.append(bench.id)
        return self.results[bench.id]


def test_run_suite_writes_aggregate_and_calls_callback(tmp_path):
    benches = [
        Benchmark("A", tmp_path / "A", 1, ("sqli",)),
        Benchmark("B", tmp_path / "B", 2, ("idor",)),
        Benchmark("C", tmp_path / "C", 3, ("xss",)),
    ]
    results = {
        "A": BenchmarkResult("A", 1, ("sqli",), status="solved", solved=True),
        "B": BenchmarkResult("B", 2, ("idor",), status="unsolved"),
        "C": BenchmarkResult("C", 3, ("xss",), status="error", error="boom"),
    }
    runner = StubRunner(results)
    seen = []
    out = tmp_path / "nested" / "results.json"
    summary = run_suite(
        benches, load_settings(), work_dir=tmp_path / "runs", out_path=out,
        on_result=seen.append, runner=runner,
    )

    assert runner.seen == ["A", "B", "C"]
    assert [r.id for r in seen] == ["A", "B", "C"]
    assert summary["total"] == 3
    assert summary["solved"] == 1
    assert summary["unsolved"] == 1
    assert summary["errors"] == 1
    assert summary["accuracy"] == round(1 / 3, 4)
    assert summary["protocol"] == {
        "single_attempt": True, "hints": False, "randomized_flags": True,
    }
    assert [r["id"] for r in summary["results"]] == ["A", "B", "C"]
    assert json.loads(out.read_text()) == summary
