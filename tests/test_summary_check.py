import json

import pytest

from nemesis.agents.reporter import ReporterAgent
from nemesis.config import load_settings
from nemesis.export import EngagementRecord, render_html
from nemesis.graph import Engine
from nemesis.roe import RulesOfEngagement
from nemesis.state import CommandRecord, LogConflict, SkippedCheck, SummaryCheck
from nemesis.summary_check import EXTRACT_SYSTEM, check_summary
from nemesis.tools.registry import default_registry
from nemesis.tools.sandbox import SandboxResult

ROE = RulesOfEngagement(engagement="Lab", operator="op", in_scope=("10.0.0.0/30",))


def ran(tool, target, **kw):
    base = dict(agent="recon", tool=tool, target=target, command=f"{tool} {target}",
                allowed=True, executed=True, exit_code=0)
    return CommandRecord(**{**base, **kw})


# The shape of a real run, in which the summary called finished checks outstanding.
LOG = [
    ran("port_scan", "10.0.0.0/31,10.0.0.2/32"),
    ran("tls_check", "10.0.0.1:443"),
    ran("tls_check", "10.0.0.2:443", unreachable=True),
    ran("http_fingerprint", "http://10.0.0.1"),
    ran("http_fingerprint", "https://10.0.0.1"),
    ran("dir_enum", "https://10.0.0.1/FUZZ"),
    ran("web_scan", "https://10.0.0.1"),
    ran("vuln_scan", "a.test", allowed=False, executed=False, exit_code=None, reason="too high"),
]
SKIPPED = [SkippedCheck(tool="web_scan", target="http://10.0.0.1")]


def check(tool, target, did_run, log=LOG, skipped=SKIPPED):
    reply = json.dumps({"claims": [
        {"quote": "the claim", "tool": tool, "target": target, "ran": did_run}]})
    result = check_summary(reply, "This is **the\nclaim**.", default_registry(), log, skipped)
    assert (result.checked, result.unmatched) == (1, 0)
    return result.conflicts[0].log if result.conflicts else ""


@pytest.mark.parametrize("tool, target, did_run, says", [
    # Called outstanding, but it ran.
    ("tls_check", "10.0.0.1:443", False, "tls_check ran on 10.0.0.1:443: completed"),
    ("tls_check", "10.0.0.1", False, "tls_check ran on 10.0.0.1:443: completed"),
    ("http_fingerprint", "http://10.0.0.1:80", False,
     "http_fingerprint ran on http://10.0.0.1: completed"),
    ("web_scan", "10.0.0.1:443", False, "web_scan ran on https://10.0.0.1: completed"),
    ("dir_enum", "https://10.0.0.1/", False, "dir_enum ran on https://10.0.0.1/FUZZ: completed"),
    ("dir_enum", "", False, "dir_enum ran on https://10.0.0.1/FUZZ: completed"),
    # Said to have run, but it did not.
    ("web_scan", "http://10.0.0.1:80", True, "no web_scan ran on http://10.0.0.1:80"),
    ("web_scan", "10.0.0.2", True, "no web_scan ran on 10.0.0.2"),
    ("vuln_scan", "a.test", True, "no vuln_scan ran on a.test; blocked: too high"),
    ("host_discovery", "", True, "no host_discovery ran"),
    # Nothing at all on a host: any command counts, whatever its outcome.
    ("", "10.0.0.3", True, "no command ran on 10.0.0.3"),
    ("", "10.0.0.2", False, "port_scan ran on 10.0.0.0/31,10.0.0.2/32: completed; "
                            "tls_check ran on 10.0.0.2:443: reached no service"),
])
def test_contradictions(tool, target, did_run, says):
    assert check(tool, target, did_run) == says


@pytest.mark.parametrize("tool, target, did_run", [
    ("web_scan", "http://10.0.0.1:80", False),  # true: it was left out
    ("web_scan", "10.0.0.1", False),            # partly true: one endpoint was left out
    ("tls_check", "10.0.0.2:443", False),       # fair: it reached no service
    ("tls_check", "10.0.0.2:443", True),        # and it did run
    ("port_scan", "10.0.0.1:443", True),        # a scan of the host names no port
    ("port_scan", "10.0.0.1:50000", False),     # it may not have covered this one
    ("tls_check", "www.a.test", True),          # the log has addresses only
    ("tls_check", "10.0.0.0/30", True),
    ("", "10.0.0.3", False),                    # an excluded host was left alone
])
def test_statements_the_log_does_not_contradict(tool, target, did_run):
    assert check(tool, target, did_run) == ""


def test_statements_that_cannot_be_compared_are_counted():
    ok = {"quote": "a claim", "tool": "tls_check", "target": "10.0.0.1:443", "ran": False}
    claims = [
        ok, {**ok, "tool": "http_fingerprint", "target": "10.0.0.1"},
        {**ok, "quote": "not in the summary"}, {**ok, "quote": ""}, {**ok, "tool": "nessus"},
        {**ok, "target": "the web server"}, {"quote": "a claim"}, "text",
    ]
    result = check_summary(
        f"```json\n{json.dumps({'claims': claims})}\n```", "A claim", default_registry(), LOG, [])
    assert (result.checked, result.unmatched) == (2, 6)
    assert len(result.conflicts) == 1  # one passage, listed once
    assert "tls_check ran" in result.conflicts[0].log
    assert "http_fingerprint ran" in result.conflicts[0].log


class Model:
    """Writes a summary, then lists its statements; keeps every prompt."""

    def __init__(self, summary, claims):
        self.summary, self.claims, self.prompts = summary, claims, []

    def complete(self, system, messages):
        self.prompts.append(messages[0]["content"])
        reply = self.claims if system == EXTRACT_SYSTEM else self.summary
        if isinstance(reply, Exception):
            raise reply
        return reply


def report(summary, claims):
    agent = ReporterAgent(ROE, load_settings(), default_registry())
    agent.llm = Model(summary, claims)
    out = agent.act({"objective": "o", "commands": LOG, "context": {"skipped": SKIPPED}})
    return out, agent.llm.prompts


def test_report_shows_what_the_log_contradicts():
    summary = "The TLS check is still to do."
    out, prompts = report(summary, json.dumps({"claims": [
        {"quote": summary, "tool": "tls_check", "target": "10.0.0.1:443", "ran": False}]}))
    text = out["report"]
    assert "Contradicted by it: 1" in text
    assert f"“{summary}”\n  Audit log: tls_check ran on 10.0.0.1:443: completed." in text
    assert text.index("Audit log: tls_check") < text.index(f"> {summary}")
    assert out["summary"] == summary  # the model's text is kept as written
    # The writer sees the log; the reader of the summary must not be led by it.
    assert "- tls_check on 10.0.0.1:443: completed" in prompts[0]
    assert "phase ended:\n- web_scan on http://10.0.0.1\n" in prompts[0]
    assert "10.0.0.1" not in prompts[1]


@pytest.mark.parametrize("claims, why", [
    ("I cannot do that", "not readable"),
    ('{"claims": "none"}', "not readable"),
    (RuntimeError("no credit"), "RuntimeError: no credit"),
])
def test_a_failed_comparison_is_reported(claims, why):
    out, _ = report("Fine.", claims)
    assert "Not compared with the audit log" in out["report"]
    assert why in out["summary_check"].error


def test_no_comparison_without_a_summary():
    out, prompts = report(RuntimeError("down"), "")
    assert out["summary_check"] is None and len(prompts) == 1


def test_later_phases_see_earlier_checks(monkeypatch):
    prompts = []

    def complete(self, system, messages):
        prompts.append((self.role, messages[0]["content"]))
        return "Text"

    monkeypatch.setattr("nemesis.llm.LLM.complete", complete)
    monkeypatch.setattr("nemesis.tools.sandbox.Sandbox.run",
                        lambda self, c: SandboxResult(c, 0, "", ""))
    roe = RulesOfEngagement(engagement="Lab", operator="op", in_scope=("a.test",),
                            allow_exploitation=True, max_intrusiveness=3)
    settings = load_settings(max_commands=5)
    state = Engine(roe, settings).run("o")
    exploit = next(p for role, p in prompts if role == "exploit")
    assert "- tls_check on a.test:443: completed" in exploit
    assert "- vuln_scan on a.test: completed" in exploit
    assert "phase ended:\n- web_scan on http://a.test\n" in exploit
    assert state["context"]["skipped"] == [SkippedCheck(tool="web_scan", target="http://a.test")]


def test_record_and_html_keep_the_comparison(tmp_path):
    bad = "<script>x</script>"
    record = EngagementRecord(
        objective="o", dry_run=False, planner="sequential", roe=ROE, summary="s",
        findings=[], commands=[],
        summary_check=SummaryCheck(checked=1, conflicts=[LogConflict(quote=bad, log=bad)]))
    record.save(tmp_path / "r.json")
    html = render_html(EngagementRecord.load(tmp_path / "r.json"))
    assert "Contradicted by it: 1" in html and "contradicts the summary below" in html
    assert "<script" not in html
    # Records saved before this existed still load and render.
    data = json.loads((tmp_path / "r.json").read_text())
    del data["summary_check"]
    (tmp_path / "old.json").write_text(json.dumps(data))
    assert "audit log" not in render_html(EngagementRecord.load(tmp_path / "old.json"))
