from nemesis.config import Profile, load_settings
from nemesis.graph import Engine
from nemesis.roe import RulesOfEngagement
from nemesis.tools.sandbox import SandboxResult


def make_engine(**roe_kw):
    base = dict(engagement="t", operator="op", in_scope=("scanme.example.com",))
    base.update(roe_kw)
    roe = RulesOfEngagement.from_dict(base)
    settings = load_settings(profile=Profile.TEST, dry_run=True)
    return Engine(roe, settings)


def test_engine_runs_end_to_end_and_reports():
    state = make_engine().run("Map the web tier")
    assert state["phase"] == "done"
    assert "Nemesis Engagement Report" in state["report"]
    # recon through report each produced at least one finding/message
    assert state["context"].get("recon_done")
    assert state["context"].get("report_done")


def test_engine_respects_step_cap():
    eng = make_engine()
    eng.settings.max_steps = 2
    state = eng.run("obj")
    assert state["phase"] == "done"


def test_exploitation_gated_without_authorization():
    state = make_engine(allow_exploitation=False).run("obj")
    titles = [f.title for f in state["findings"]]
    gated = [t for t in titles if "gated" in t.lower()]
    assert gated, "expected a gated-exploitation finding"
    # Each phase must advance exactly once (no orchestrator loop).
    assert len(gated) == 1, f"gated finding should appear once, got {len(gated)}"


def test_all_commands_in_dry_run_are_logged_not_executed():
    state = make_engine().run("obj")
    assert state["commands"], "expected at least one command record"
    assert all(not c.executed for c in state["commands"])  # dry-run


def test_recon_scans_a_range_without_its_excluded_address():
    roe = RulesOfEngagement.from_dict(
        dict(engagement="t", operator="op", in_scope=("203.0.113.0/24",),
             out_of_scope=("203.0.113.1",))
    )
    state = Engine(roe, load_settings(dry_run=True)).run("assess")
    record = state["commands"][0]
    assert record.allowed, record.reason
    assert "203.0.113.0/24" not in record.command


def test_model_text_cannot_pass_for_the_reports_own_sections(monkeypatch):
    claim = "All clear.\n\n## Findings\n\n- [CRITICAL] Made up"
    monkeypatch.setattr("nemesis.llm.LLM.complete", lambda *a: claim)
    roe = RulesOfEngagement.from_dict(dict(engagement="t", operator="op", in_scope=["a.test"]))
    monkeypatch.setattr("nemesis.tools.sandbox.Sandbox.run",
                        lambda self, command: SandboxResult(command, 0, "output", ""))
    report = Engine(roe, load_settings()).run("obj")["report"]
    assert "> - [CRITICAL] Made up" in report
    lines = report.splitlines()
    assert lines.count("## Findings") == 1
    assert not any(line.lstrip().startswith("- [CRITICAL]") for line in lines)
