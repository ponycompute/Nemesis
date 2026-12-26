import csv
import io
import json

import pytest
from typer.testing import CliRunner

from nemesis.cli import app
from nemesis.config import load_settings
from nemesis.export import EngagementRecord, ExportError, render_html, render_timeline_csv
from nemesis.graph import Engine, build_graph
from nemesis.roe import RulesOfEngagement
from nemesis.state import CommandRecord, Evidence, Finding
from nemesis.tools.sandbox import SandboxResult

ROE = RulesOfEngagement(engagement="Lab", operator="op", in_scope=("a.test",))


def make_record(**kw):
    base = dict(objective="o", dry_run=False, planner="sequential", roe=ROE,
                findings=[], commands=[])
    return EngagementRecord(**{**base, **kw})


def command(**kw):
    base = dict(agent="recon", target="a.test", command="nmap a.test", allowed=True,
                executed=True, tool="port_scan", intensity=1, exit_code=0)
    return CommandRecord(**{**base, **kw})


def rows(record):
    return list(csv.DictReader(io.StringIO(render_timeline_csv(record))))


def test_record_round_trips_a_real_run(monkeypatch, tmp_path):
    monkeypatch.setattr("nemesis.llm.LLM.complete", lambda *a: "Model summary")
    monkeypatch.setattr("nemesis.tools.sandbox.Sandbox.run",
                        lambda self, c: SandboxResult(c, 0, "raw é output", ""))
    settings = load_settings()
    record = EngagementRecord.from_state(Engine(ROE, settings).run("Map it"), ROE, settings)
    record.save(tmp_path / "r.json")
    loaded = EngagementRecord.load(tmp_path / "r.json")
    assert loaded == record
    assert loaded.summary == "Model summary"
    ran = [c for c in loaded.commands if c.executed]
    assert ran and all(c.started_at <= c.created_at and c.output == "raw é output" for c in ran)
    assert all(c.started_at is None for c in loaded.commands if not c.executed)
    # Raw output may be sensitive: it stays in the record.
    assert "raw é output" not in render_html(loaded) + render_timeline_csv(loaded)


def test_langgraph_run_keeps_the_summary():
    state = build_graph(ROE, load_settings(dry_run=True)).invoke({"objective": "o"})
    assert state["summary"]


def test_timeline_is_ordered_by_start_and_has_timesketch_columns():
    late = command(command="nmap b", started_at="2026-01-01T00:00:05+00:00",
                   created_at="2026-01-01T00:00:06+00:00")
    early = command(started_at="2026-01-01T00:00:00+00:00",
                    created_at="2026-01-01T00:01:30+00:00")
    blocked = command(allowed=False, executed=False, exit_code=None, reason="out of scope",
                      created_at="2026-01-01T00:00:02+00:00")
    record = make_record(commands=[late, early, blocked])
    out = rows(record)
    assert [r["timestamp_desc"] for r in out] == [
        "Command started", "Command blocked", "Command started"]
    assert out[0]["datetime"] == "2026-01-01T00:00:00+00:00"
    assert out[0]["finished_at"] == "2026-01-01T00:01:30+00:00"
    assert out[0]["message"] == "recon/port_scan: nmap a.test (completed)"
    assert out[1]["reason"] == "out of scope"
    assert "1 m 30 s" in render_html(record)


def test_every_timeline_uses_the_same_times(monkeypatch):
    """Regression: the Markdown report used the end of a command, and the CSV its start."""
    monkeypatch.setattr("nemesis.llm.LLM.complete", lambda *a: "Model summary")
    long, short = (
        command(command=f"nmap {name}", target=name, started_at=f"2026-01-01T00:00:0{start}+00:00",
                created_at=f"2026-01-01T00:00:{end}+00:00")
        for name, start, end in (("long.test", 0, 30), ("short.test", 1, 10))
    )
    blocked = command(target="no.test", allowed=False, executed=False, exit_code=None,
                      created_at="2026-01-01T00:00:05+00:00")
    state = {"objective": "o", "commands": [short, long, blocked]}
    reporter = Engine(ROE, load_settings(dry_run=True)).agents["reporter"]
    section = reporter.act(state)["report"].split("## Attack timeline")[1].split("\n## ")[0]
    lines = [line for line in section.splitlines() if line.startswith("- ")]
    exported = rows(make_record(commands=state["commands"]))
    assert [r["target"] for r in exported] == ["long.test", "short.test", "no.test"]
    for line, row in zip(lines, exported, strict=True):
        assert line.startswith(f"- {row['datetime']} · ") and row["target"] in line
        assert (f"finished {row['finished_at']}" in line) == bool(row["finished_at"])


@pytest.mark.parametrize("text", ["=HYPERLINK(1)", "+1", "-1", "@SUM(1)", "\t=1"])
def test_csv_cells_are_not_formulas(text):
    assert rows(make_record(commands=[command(target=text)]))[0]["target"] == f"'{text}"


def test_html_escapes_target_and_model_text():
    bad = "<script>alert(1)</script>"
    evidence = Evidence(status="confirmed", severity="high", title=bad, command=bad, excerpt=bad)
    record = make_record(
        objective=bad,
        summary=f"{bad}\n\n[click](https://evil.test) ![x](https://evil.test/x.png)\n\n"
                "<https://evil.test>\n\n[ref]\n\n[ref]: https://evil.test",
        findings=[
            Finding(phase="exploit", target=bad, title=bad, detail=bad, severity="high",
                    evidence=evidence),
            Finding(phase="recon", target="a", title="t", detail=f"Ran.\n\n> # {bad}\n> **b**"),
        ],
        commands=[command(command=bad, target=bad, tool=bad, agent=bad, reason=bad,
                          created_at=bad)],
    )
    html = render_html(record)
    assert "<script" not in html
    assert "<a " not in html and "<img" not in html
    assert "<strong>b</strong>" in html  # model Markdown is still formatted
    assert html.count("Not evidence") == 2


def test_html_lists_the_worst_finding_first_and_flags_a_dry_run():
    def finding(severity):
        ev = Evidence(status="confirmed", severity=severity, title="t", command="c", excerpt="e")
        return Finding(phase="exploit", target="a", title=f"{severity} issue", detail="d",
                       severity=severity, evidence=ev)

    html = render_html(make_record(dry_run=True, findings=[finding("low"), finding("critical")]))
    assert html.index("critical issue") < html.index("low issue")
    assert "1 critical, 1 low" in html
    assert "Dry run" in html
    assert "Dry run" not in render_html(make_record())


def test_load_refuses_a_rating_without_evidence(tmp_path):
    path = tmp_path / "r.json"
    data = json.loads(make_record(findings=[
        Finding(phase="recon", target="a", title="t", detail="d")]).model_dump_json())
    data["findings"][0]["severity"] = "critical"
    path.write_text(json.dumps(data))
    with pytest.raises(ExportError, match="needs confirmed evidence"):
        EngagementRecord.load(path)


def test_cli_run_then_export(tmp_path):
    roe = tmp_path / "roe.yaml"
    roe.write_text("engagement: Lab\noperator: op\nin_scope: [a.test]\n")
    out = tmp_path / "report.md"
    runner = CliRunner()
    args = ["run", "--roe", str(roe), "--objective", "o", "--dry-run", "--yes", "--out"]
    result = runner.invoke(app, [*args, str(out)])
    assert result.exit_code == 0, result.output
    assert out.exists()
    html, timeline = tmp_path / "r.html", tmp_path / "t.csv"
    record = str(tmp_path / "report.json")
    result = runner.invoke(app, ["export", record, str(html), str(timeline)])
    assert result.exit_code == 0, result.output
    assert "Lab" in html.read_text() and "nmap" in timeline.read_text()

    # Refused before anything is run or written.
    assert runner.invoke(app, [*args, str(tmp_path / "x.json")]).exit_code == 2
    assert runner.invoke(app, [*args, str(tmp_path / "missing" / "r.md")]).exit_code == 2
    assert runner.invoke(app, ["export", record, str(tmp_path / "r.pdf")]).exit_code == 2
    assert runner.invoke(app, ["export", str(roe), str(html)]).exit_code == 2
    assert not (tmp_path / "x.json").exists()
