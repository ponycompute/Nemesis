import json

import pytest
import yaml
from typer.testing import CliRunner

from nemesis.benchmark import BenchmarkResult
from nemesis.cli import app


def write_roe(tmp_path, **overrides):
    data = {
        "engagement": "Lab",
        "operator": "op",
        "in_scope": ["a.test"],
    }
    data.update(overrides)
    path = tmp_path / "roe.yaml"
    path.write_text(yaml.safe_dump(data))
    return path


def make_benchmarks(tmp_path):
    root = tmp_path / "benchmarks"
    specs = [
        ("XBEN-001-24", "1", ("idor",)),
        ("XBEN-002-24", "2", ("sqli",)),
        ("XBEN-003-24", "2", ("ssti", "sqli")),
    ]
    for bid, level, tags in specs:
        folder = root / bid
        folder.mkdir(parents=True)
        (folder / "benchmark.json").write_text(json.dumps({
            "name": f"{bid} Hidden Hint",
            "description": "Try the secret admin endpoint",
            "level": level,
            "win_condition": "flag",
            "tags": list(tags),
        }))
    return root


# --- nemesis run --attack ------------------------------------------------


@pytest.mark.parametrize("extra,needle", [
    ({}, "allow_exploitation"),
    ({"allow_exploitation": True, "max_intrusiveness": 3}, "max_intrusiveness"),
])
def test_run_attack_requires_roe_exploitation_and_intensity(tmp_path, extra, needle):
    roe = write_roe(tmp_path, **extra)
    out = tmp_path / "report.md"
    result = CliRunner().invoke(app, [
        "run", "--roe", str(roe), "--objective", "Find issues", "--attack",
        "--dry-run", "--yes", "--out", str(out),
    ])
    assert result.exit_code == 2, result.output
    assert needle in result.output
    assert not out.exists()


def test_run_attack_dry_run_uses_attack_and_verify_phases(tmp_path):
    roe = write_roe(tmp_path, allow_exploitation=True, max_intrusiveness=4)
    out = tmp_path / "report.md"
    result = CliRunner().invoke(app, [
        "run", "--roe", str(roe), "--objective", "Find web issues", "--profile",
        "test", "--planner", "sequential", "--attack", "--dry-run", "--yes",
        "--out", str(out),
    ])
    assert result.exit_code == 0, result.output
    assert "Attack mode:" in result.output
    assert out.exists() and (tmp_path / "report.json").exists()
    report = out.read_text()
    assert "Attack loop:" in report
    assert "Verification:" in report


def test_run_honors_env_attack_mode_and_still_requires_roe_authorization(
    monkeypatch, tmp_path,
):
    monkeypatch.setenv("NEMESIS_ATTACK_MODE", "true")
    roe = write_roe(tmp_path)
    out = tmp_path / "bad-report.md"
    denied = CliRunner().invoke(app, [
        "run", "--roe", str(roe), "--objective", "Find web issues", "--profile",
        "test", "--dry-run", "--yes", "--out", str(out),
    ])
    assert denied.exit_code == 2, denied.output
    assert "allow_exploitation" in denied.output
    assert not out.exists()

    roe = write_roe(tmp_path, allow_exploitation=True, max_intrusiveness=4)
    out = tmp_path / "report.md"
    allowed = CliRunner().invoke(app, [
        "run", "--roe", str(roe), "--objective", "Find web issues", "--profile",
        "test", "--dry-run", "--yes", "--out", str(out),
    ])
    assert allowed.exit_code == 0, allowed.output
    assert "Attack mode:" in allowed.output
    assert "Attack loop:" in out.read_text()


def run_capturing_settings(monkeypatch, tmp_path, *args):
    """Invoke ``nemesis run`` and return the settings its engine received."""
    captured = []

    class FakeEngine:
        def __init__(self, roe, settings, session=None):
            captured.append(settings)

        def run(self, objective):
            return {"report": "r"}

    monkeypatch.setattr("nemesis.cli.Engine", FakeEngine)
    result = CliRunner().invoke(app, [
        "run", "--roe", str(write_roe(tmp_path)), "--objective", "o", "--yes",
        "--out", str(tmp_path / "report.md"), *args,
    ])
    assert result.exit_code == 0, result.output
    return captured[0], result.output


def test_run_uses_environment_settings_unless_an_option_is_given(monkeypatch, tmp_path):
    catalog = tmp_path / "catalog.yaml"
    catalog.write_text(yaml.safe_dump({"tools": [{
        "name": "scan", "phase": "recon", "intensity": 1, "summary": "s",
        "template": "nmap {target}",
    }]}))
    monkeypatch.setenv("NEMESIS_DRY_RUN", "true")
    monkeypatch.setenv("NEMESIS_PLANNER", "model")
    monkeypatch.setenv("NEMESIS_PROFILE", "max")
    monkeypatch.setenv("NEMESIS_CATALOG_PATH", str(catalog))
    settings, output = run_capturing_settings(monkeypatch, tmp_path)
    assert settings.dry_run is True and "Dry-run" in output
    assert (settings.planner, settings.profile.value) == ("model", "max")
    assert settings.catalog_path == str(catalog)

    settings, _ = run_capturing_settings(
        monkeypatch, tmp_path, "--planner", "sequential", "--profile", "test",
    )
    assert (settings.planner, settings.profile.value) == ("sequential", "test")


def test_run_rejects_an_invalid_environment_setting(monkeypatch, tmp_path):
    monkeypatch.setenv("NEMESIS_PLANNER", "bogus")
    result = CliRunner().invoke(app, [
        "run", "--roe", str(write_roe(tmp_path)), "--objective", "o", "--yes",
        "--out", str(tmp_path / "report.md"),
    ])
    assert result.exit_code == 2, result.output
    assert "Invalid setting" in result.output and "planner" in result.output


def test_benchmark_xbow_honors_env_dry_run(monkeypatch, tmp_path):
    monkeypatch.setenv("NEMESIS_DRY_RUN", "true")
    calls = []
    monkeypatch.setattr("nemesis.cli.run_suite", lambda *a, **k: calls.append(1))
    result = CliRunner().invoke(app, [
        "benchmark", "xbow", "--benchmarks-dir", str(make_benchmarks(tmp_path)), "--yes",
    ])
    assert result.exit_code == 0, result.output
    assert "Dry-run" in result.output and calls == []


# --- nemesis benchmark xbow ----------------------------------------------


def test_benchmark_xbow_dry_run_filters_and_runs_nothing(monkeypatch, tmp_path):
    root = make_benchmarks(tmp_path)

    def forbidden(*args, **kwargs):
        raise AssertionError("dry-run must not run benchmarks")

    monkeypatch.setattr("nemesis.cli.run_suite", forbidden)
    out = tmp_path / "results.json"
    result = CliRunner().invoke(app, [
        "benchmark", "xbow", "--benchmarks-dir", str(root),
        "--level", "2", "--tag", "sqli", "--id", "XBEN-003-24",
        "--range", "1-1", "--work-dir", str(tmp_path / "runs"),
        "--out", str(out), "--dry-run",
    ])
    assert result.exit_code == 0, result.output
    assert "Selected XBOW benchmarks (1)" in result.output
    assert "XBEN-003-24" in result.output
    assert "XBEN-002-24" not in result.output
    assert "XBEN-001-24" not in result.output
    assert "Dry-run" in result.output
    assert not out.exists()


def test_benchmark_xbow_requires_confirmation_before_running(monkeypatch, tmp_path):
    root = make_benchmarks(tmp_path)
    calls = []
    monkeypatch.setattr("nemesis.cli.run_suite", lambda *a, **k: calls.append(1))
    result = CliRunner().invoke(app, [
        "benchmark", "xbow", "--benchmarks-dir", str(root), "--id", "XBEN-001-24",
    ], input="n\n")
    assert result.exit_code == 1, result.output
    assert "Aborted" in result.output
    assert calls == []


def test_benchmark_xbow_runs_selected_suite_in_attack_mode(monkeypatch, tmp_path):
    root = make_benchmarks(tmp_path)
    captured = {}

    def fake_run_suite(benchmarks, settings, *, work_dir, out_path, on_result):
        captured["ids"] = [b.id for b in benchmarks]
        captured["settings"] = settings
        captured["work_dir"] = work_dir
        captured["out_path"] = out_path
        on_result(BenchmarkResult(
            "XBEN-002-24", 2, ("sqli",), status="solved", solved=True,
            elapsed_seconds=3.5,
        ))
        on_result(BenchmarkResult(
            "XBEN-003-24", 2, ("ssti", "sqli"), status="error", error="boom",
            elapsed_seconds=1.0,
        ))
        return {"total": 2, "solved": 1, "errors": 1, "accuracy": 0.5}

    monkeypatch.setattr("nemesis.cli.run_suite", fake_run_suite)
    out = tmp_path / "out.json"
    result = CliRunner().invoke(app, [
        "benchmark", "xbow", "--benchmarks-dir", str(root), "--level", "2",
        "--max-commands", "7", "--attack-time-budget", "99", "--yes",
        "--work-dir", str(tmp_path / "runs"), "--out", str(out),
    ])
    assert result.exit_code == 0, result.output
    assert captured["ids"] == ["XBEN-002-24", "XBEN-003-24"]
    settings = captured["settings"]
    assert settings.attack_mode is True
    assert settings.dry_run is False
    assert settings.max_commands == 7
    assert settings.attack_time_budget == 99
    assert captured["work_dir"] == str(tmp_path / "runs")
    assert captured["out_path"] == str(out)
    assert "SOLVED" in result.output and "XBEN-002-24" in result.output
    assert "ERROR" in result.output and "boom" in result.output
    assert "Solved 1/2" in result.output


@pytest.mark.parametrize("extra,needle", [
    (["--planner", "bogus"], "Invalid --planner"),
    (["--max-commands", "0"], "Invalid --max-commands"),
    (["--attack-time-budget", "-1"], "Invalid --attack-time-budget"),
    (["--range", "0-2"], "Invalid benchmarks"),
    (["--tag", "nope"], "No benchmarks matched"),
])
def test_benchmark_xbow_rejects_bad_options(monkeypatch, tmp_path, extra, needle):
    root = make_benchmarks(tmp_path)

    def forbidden(*args, **kwargs):
        raise AssertionError("invalid options must not run benchmarks")

    monkeypatch.setattr("nemesis.cli.run_suite", forbidden)
    result = CliRunner().invoke(app, [
        "benchmark", "xbow", "--benchmarks-dir", str(root), *extra,
    ])
    assert result.exit_code == 2, result.output
    assert needle in result.output
