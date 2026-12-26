import json
from types import SimpleNamespace

import pytest

from nemesis.agents.attack import AttackAgent
from nemesis.agents.json_reply import extract_json_object
from nemesis.agents.post_exploit import PostExploitAgent
from nemesis.agents.reporter import ReporterAgent
from nemesis.agents.verify import VerifierAgent, _location
from nemesis.attack_chain import build_attack_chain
from nemesis.config import load_settings
from nemesis.export import EngagementRecord, render_timeline_csv
from nemesis.roe import RulesOfEngagement
from nemesis.state import Evidence, Finding
from nemesis.tools.registry import default_registry
from nemesis.tools.sandbox import SandboxResult


def _confirmed_finding():
    ev = Evidence(
        status="confirmed", severity="high", rating="reproduced",
        title="Server-Side Template Injection on http://10.0.0.5:5000/",
        location="10.0.0.5 5000/tcp", check="reproduction + negative control",
        command="curl -sS -i http://10.0.0.5:5000/", excerpt="FLAG{deadbeef}",
    )
    return Finding(
        phase="verify", target="10.0.0.5", title=ev.title,
        detail="d", severity="high", evidence=ev,
    )


def test_attack_mode_context_names_the_free_shell_as_authorized():
    state = make_state()
    agent = PostExploitAgent(authorized_roe(), attack_settings(), default_registry())
    ctx = agent._ctx(state)
    assert "free_shell (i4): authorized free shell" in ctx

    # A non-attack engagement never offers the free shell.
    plain = PostExploitAgent(authorized_roe(), load_settings(dry_run=True), default_registry())
    assert "free_shell" not in plain._ctx(state)


def test_post_exploit_prompt_includes_confirmed_evidence(monkeypatch):
    state = make_state()
    state["findings"] = [_confirmed_finding(), Finding(
        phase="recon", target="10.0.0.5", title="open port", detail="d",
    )]
    seen = {}
    use_llm(monkeypatch, _capture(seen))
    PostExploitAgent(authorized_roe(), attack_settings(), default_registry()).act(state)
    prompt = seen["prompt"]
    assert "FLAG{deadbeef}" in prompt
    assert "Server-Side Template Injection on http://10.0.0.5:5000/" in prompt
    # The unproven recon note is not presented as confirmed evidence.
    assert "Confirmed evidence (proven" in prompt


class _capture:
    def __init__(self, seen):
        self.seen = seen

    def complete(self, system, messages):
        self.seen["prompt"] = messages[-1]["content"]
        return "impact analysis"


class ScriptedLLM:
    def __init__(self, responses):
        self.responses = list(responses)
        self.calls = []

    def complete(self, system, messages):
        self.calls.append((system, messages))
        if not self.responses:
            raise AssertionError("unexpected extra model call")
        response = self.responses.pop(0)
        if isinstance(response, Exception):
            raise response
        return response if isinstance(response, str) else json.dumps(response)


def authorized_roe(**kw):
    base = dict(
        engagement="t", operator="op", in_scope=("10.0.0.5",),
        allow_exploitation=True, max_intrusiveness=4,
    )
    base.update(kw)
    return RulesOfEngagement.from_dict(base)


def attack_settings(**kw):
    base = dict(attack_mode=True, dry_run=False, max_steps=8, max_commands=8)
    base.update(kw)
    return load_settings(**base)


def make_state(**context):
    return {
        "objective": "Find vulnerabilities",
        "phase": "attack",
        "step": 1,
        "findings": [],
        "commands": [],
        "messages": [],
        "context": dict(context),
    }


def use_llm(monkeypatch, llm):
    monkeypatch.setattr("nemesis.agents.base.make_llm", lambda role, settings: llm)


def patch_shell(monkeypatch, outputs=None):
    calls = []
    outputs = outputs or {}

    def fake_run_shell(self, command, offline=False):
        if offline:  # the firewall is closed, so the target's answer never arrives
            return SandboxResult(command, 7, "", "could not connect")
        calls.append(command)
        return SandboxResult(command, 0, outputs.get(command, "ok"), "")

    monkeypatch.setattr("nemesis.tools.sandbox.Sandbox.run_shell", fake_run_shell)
    return calls


# --- JSON extraction -----------------------------------------------------

def test_extract_json_object_handles_prose_nested_and_bad_replies():
    assert extract_json_object('Sure: {"a": 1, "b": {"c": 2}} thanks') == {
        "a": 1, "b": {"c": 2},
    }
    assert extract_json_object("[1, 2]") is None
    assert extract_json_object("no json here") is None
    assert extract_json_object("{broken") is None
    assert extract_json_object("") is None


# --- AttackAgent ---------------------------------------------------------

@pytest.mark.parametrize("settings,roe,needle", [
    ({"attack_mode": False}, {}, "disabled"),
    ({"attack_mode": True}, {"allow_exploitation": False}, "allow_exploitation"),
    ({"attack_mode": True}, {"max_intrusiveness": 3}, "max_intrusiveness >= 4"),
])
def test_attack_agent_is_gated_without_both_locks(monkeypatch, settings, roe, needle):
    roe_obj = authorized_roe(**roe)
    settings_obj = load_settings(dry_run=True, **settings)
    agent = AttackAgent(roe_obj, settings_obj, default_registry())
    result = agent.act(make_state())
    assert result["context"]["attack_done"] is True
    assert result["context"]["attack_attempts"] == []
    assert "commands" not in result
    assert needle in result["context"]["attack_stop_reason"]
    assert len(result["findings"]) == 1
    assert result["findings"][0].severity == "info"
    assert "gated" in result["findings"][0].title.lower()


def test_attack_loop_records_attempts_and_candidates_without_rating(monkeypatch):
    llm = ScriptedLLM([
        {"analysis": "", "candidate": False, "done": False,
         "playbook": "sqli", "target": "http://10.0.0.5:8080/login",
         "hypothesis": "Quote triggers a database error"},
        {"command": "curl -s 'http://10.0.0.5:8080/login?id=1''"},
        {"analysis": "SQL syntax error suggests injection", "candidate": True,
         "signal": "SQL_SYNTAX_MARKER", "done": False,
         "playbook": "ssti", "target": "http://10.0.0.5:8080/render",
         "hypothesis": "Arithmetic template expression is evaluated"},
        {"command": "curl -s 'http://10.0.0.5:8080/render?name={{7*7}}'"},
        {"analysis": "The response reflects 49", "candidate": True,
         "signal": "template-marker", "done": True, "reason": "goal reached"},
    ])
    use_llm(monkeypatch, llm)
    calls = patch_shell(monkeypatch, {
        "curl -s 'http://10.0.0.5:8080/login?id=1''": "SQL_SYNTAX_MARKER near quote",
        "curl -s 'http://10.0.0.5:8080/render?name={{7*7}}'": "result: 49",
    })
    agent = AttackAgent(authorized_roe(), attack_settings(max_commands=20), default_registry())
    result = agent.act(make_state())

    assert calls == [
        "curl -s 'http://10.0.0.5:8080/login?id=1''",
        "curl -s 'http://10.0.0.5:8080/render?name={{7*7}}'",
    ]
    context = result["context"]
    assert context["attack_done"] is True
    assert context["attack_stop_reason"] == "goal reached"
    assert len(context["attack_attempts"]) == 2
    assert [a["status"] for a in context["attack_attempts"]] == ["completed", "completed"]
    assert len(context["attack_candidates"]) == 2
    assert context["attack_candidates"][0]["playbook"] == "sqli"
    assert context["attack_candidates"][0]["signal"] == "SQL_SYNTAX_MARKER"
    assert context["attack_candidates"][1]["playbook"] == "ssti"
    assert len(result["commands"]) == 2
    for record in result["commands"]:
        assert record.allowed and record.executed
        assert record.tool == "free_shell" and record.intensity == 4
    # The model's findings stay informational; only verification may rate.
    assert all(f.severity == "info" for f in result["findings"])
    summary = result["findings"][0]
    assert summary.title.startswith("Attack loop: 2 attempt(s), 2 candidate(s)")
    assert "> The response reflects 49" in summary.detail
    # The playbook body was loaded on demand for the chosen book.
    attempt_prompts = [messages[-1]["content"] for _, messages in llm.calls]
    assert any("SQL Injection" in p and "Use when" in p for p in attempt_prompts)
    assert any("- sqli:" in p for p in attempt_prompts)


def test_attack_rejects_unknown_playbook_and_out_of_scope_target(monkeypatch):
    llm = ScriptedLLM([
        {"playbook": "phishing", "target": "http://10.0.0.5/", "hypothesis": "x"},
        {"playbook": "sqli", "target": "http://evil.test/", "hypothesis": "y"},
    ])
    use_llm(monkeypatch, llm)
    calls = patch_shell(monkeypatch)
    agent = AttackAgent(authorized_roe(), attack_settings(), default_registry())
    result = agent.act(make_state())

    assert calls == []
    assert len(result["commands"]) == 2
    assert all(not c.allowed and not c.executed for c in result["commands"])
    assert "unknown playbook" in result["commands"][0].reason
    assert "not in the approved scope" in result["commands"][1].reason
    assert "no valid plan" in result["context"]["attack_stop_reason"]
    assert result["context"]["attack_attempts"] == []


def test_attack_respects_command_cap(monkeypatch):
    llm = ScriptedLLM([
        {"playbook": "sqli", "target": "http://10.0.0.5/", "hypothesis": "try one"},
        {"command": "curl -s http://10.0.0.5/"},
        {"analysis": "no signal", "candidate": False, "signal": "", "done": False,
         "playbook": "sqli", "target": "http://10.0.0.5/", "hypothesis": "ignored"},
    ])
    use_llm(monkeypatch, llm)
    calls = patch_shell(monkeypatch)
    agent = AttackAgent(authorized_roe(), attack_settings(max_commands=1), default_registry())
    result = agent.act(make_state())

    assert len(calls) == 1
    assert len(result["commands"]) == 1
    assert result["context"]["attack_stop_reason"] == "the limit of 1 commands was reached"
    assert len(llm.calls) == 3
    assert "budget is exhausted" in llm.calls[-1][1][-1]["content"]


@pytest.mark.parametrize("settings_kw,stop", [
    ({"max_commands": 1, "max_steps": 8}, "the limit of 1 commands was reached"),
    ({"max_commands": 8, "max_steps": 1}, "the limit of 1 attack steps was reached"),
])
def test_attack_assesses_last_attempt_when_a_limit_stops_the_loop(
    monkeypatch, settings_kw, stop,
):
    flag = "FLAG{" + "a" * 64 + "}"
    llm = ScriptedLLM([
        {"playbook": "sqli", "target": "http://10.0.0.5/", "hypothesis": "capture flag"},
        {"command": "curl -s http://10.0.0.5/flag"},
        {"analysis": f"output contains {flag}", "candidate": True, "signal": flag,
         "done": False, "playbook": "sqli", "target": "http://10.0.0.5/",
         "hypothesis": "ignored"},
    ])
    use_llm(monkeypatch, llm)
    patch_shell(monkeypatch, {"curl -s http://10.0.0.5/flag": f"secrets: {flag}"})
    agent = AttackAgent(
        authorized_roe(), attack_settings(**settings_kw), default_registry()
    )
    result = agent.act(make_state())

    assert result["context"]["attack_stop_reason"] == stop
    assert len(result["context"]["attack_attempts"]) == 1
    attempt = result["context"]["attack_attempts"][0]
    assert attempt["analysis"] == f"output contains {flag}"
    assert attempt["candidate"] is True
    assert len(result["context"]["attack_candidates"]) == 1
    assert result["context"]["attack_candidates"][0]["signal"] == flag


def attempt_reply(n, candidate=False):
    return {"analysis": "a", "candidate": candidate, "signal": "", "playbook": "sqli",
            "target": "http://10.0.0.5/", "hypothesis": f"h{n}"}


def test_direct_capture_on_done_is_recorded_as_a_candidate(monkeypatch):
    # The model captures the flag, then ends the loop giving only the signal
    # (no explicit candidate flag). It must still reach verification.
    cmd = "curl -s http://10.0.0.5/admin"
    use_llm(monkeypatch, ScriptedLLM([
        {"analysis": "", "candidate": False, "signal": "", "done": False,
         "playbook": "idor", "target": "http://10.0.0.5/admin", "hypothesis": "h"},
        {"command": cmd},
        {"analysis": "captured the flag", "candidate": False, "signal": "FLAG{abc}",
         "done": True, "reason": "flag captured"},
    ]))
    patch_shell(monkeypatch, {cmd: "page FLAG{abc} end"})
    result = AttackAgent(authorized_roe(), attack_settings(), default_registry()).act(make_state())
    candidates = result["context"]["attack_candidates"]
    assert len(candidates) == 1
    assert candidates[0]["signal"] == "FLAG{abc}"
    assert candidates[0]["command"] == cmd
    assert "FLAG{abc}" in candidates[0]["output"]


def test_attack_leaves_enough_commands_to_verify_its_candidates(monkeypatch):
    # Every attempt succeeds, so each one adds a candidate to verify.
    replies = []
    for n in range(20):
        replies += [attempt_reply(n, candidate=n > 0), {"command": f"curl -s {n}"}]
    use_llm(monkeypatch, ScriptedLLM(replies))
    calls = patch_shell(monkeypatch, {f"curl -s {n}": "SIGNAL" for n in range(20)})
    settings = attack_settings(max_commands=20, max_steps=20)
    result = AttackAgent(authorized_roe(), settings, default_registry()).act(make_state())
    context = result["context"]
    assert "kept for verification" in context["attack_stop_reason"]
    found = len(context["attack_candidates"])
    assert found >= 3
    assert 20 - len(calls) >= 3 * found

    # The verifier can now run the whole experiment for each of them.
    use_llm(monkeypatch, ScriptedLLM([
        {"attack_input": "curl", "benign_input": "echo", "signal": "SIGNAL"}
        for _ in range(found)
    ]))
    patch_shell(monkeypatch, {f"curl -s {n}": "SIGNAL" for n in range(20)})
    state = make_state(**context)
    state["commands"] = result["commands"]
    verified = VerifierAgent(authorized_roe(), settings, default_registry()).act(state)
    statuses = [r["status"] for r in verified["context"]["verification_results"]]
    assert statuses == ["confirmed"] * found


def test_attack_leaves_time_for_verification(monkeypatch):
    clock = iter([1000.0, 1000.0, 1000.0, 1076.0])
    monkeypatch.setattr("nemesis.agents.attack.time", SimpleNamespace(time=lambda: next(clock)))
    use_llm(monkeypatch, ScriptedLLM([
        attempt_reply(0), {"command": "curl -s 0"}, attempt_reply(1, candidate=True),
    ]))
    patch_shell(monkeypatch)
    settings = attack_settings(attack_time_budget=100)
    result = AttackAgent(authorized_roe(), settings, default_registry()).act(make_state())
    assert "time budget of 100s" in result["context"]["attack_stop_reason"]
    assert len(result["context"]["attack_candidates"]) == 1


def test_assessment_sees_the_end_of_a_long_output(monkeypatch):
    llm = ScriptedLLM([
        attempt_reply(0), {"command": "curl -s long"}, {"analysis": "found", "done": True},
    ])
    use_llm(monkeypatch, llm)
    patch_shell(monkeypatch, {"curl -s long": "x" * 9000 + "END_MARKER"})
    result = AttackAgent(
        authorized_roe(), attack_settings(), default_registry()
    ).act(make_state())
    assert "END_MARKER" in llm.calls[-1][1][-1]["content"]
    record = result["commands"][0]
    assert len(record.output) == 4000
    assert "full_output" not in record.model_dump()  # the saved record stays small


def test_attack_records_model_failure_as_stopped_summary(monkeypatch):
    llm = ScriptedLLM([RuntimeError("provider unavailable")])
    use_llm(monkeypatch, llm)
    agent = AttackAgent(authorized_roe(), attack_settings(), default_registry())
    result = agent.act(make_state())
    assert result["context"]["attack_done"] is True
    assert "model call failed" in result["context"]["attack_stop_reason"]
    assert result["context"]["attack_attempts"] == []
    assert all(f.severity == "info" for f in result["findings"])


def test_attack_dry_run_uses_echo_model_and_stops_cleanly():
    settings = attack_settings(dry_run=True)
    agent = AttackAgent(authorized_roe(), settings, default_registry())
    result = agent.act(make_state())
    assert result["context"]["attack_done"] is True
    assert result["context"]["attack_attempts"] == []
    assert "did not return a JSON object" in result["context"]["attack_stop_reason"]
    assert not any(c.executed for c in result.get("commands", []))


# --- VerifierAgent -------------------------------------------------------

def candidate(**kw):
    base = {
        "playbook": "sqli",
        "target": "http://10.0.0.5:8080/login",
        "hypothesis": "Quote triggers a database error",
        "command": "curl -s a",
        "output": "SQL_SYNTAX_MARKER near quote",
        "signal": "SQL_SYNTAX_MARKER",
    }
    base.update(kw)
    return base


def verify_state(*candidates):
    return make_state(attack_candidates=list(candidates), attack_started_at=None)


def test_verify_with_no_candidates_or_gated(monkeypatch):
    agent = VerifierAgent(authorized_roe(), attack_settings(), default_registry())
    empty = agent.act(verify_state())
    assert empty["context"]["verify_done"] is True
    assert empty["context"]["verification_results"] == []
    assert "no candidates" in empty["findings"][0].title
    assert "commands" not in empty

    gated_agent = VerifierAgent(
        authorized_roe(), attack_settings(attack_mode=False), default_registry()
    )
    gated = gated_agent.act(verify_state(candidate()))
    assert gated["findings"][0].severity == "info"
    assert "gated" in gated["findings"][0].title.lower()
    assert "commands" not in gated


def test_verify_confirms_only_with_reproduction_and_clean_control(monkeypatch):
    reproduce = "curl -s \"http://10.0.0.5:8080/login?id=1'\""
    control = "curl -s \"http://10.0.0.5:8080/login?id=1\""
    llm = ScriptedLLM([{
        "attack_input": "1'", "benign_input": "1", "signal": "SQL_SYNTAX_MARKER",
    }])
    use_llm(monkeypatch, llm)
    calls = patch_shell(monkeypatch, {
        reproduce: "HTTP 500 SQL_SYNTAX_MARKER near quote",
        control: "HTTP 200 Login form",
    })
    agent = VerifierAgent(authorized_roe(), attack_settings(), default_registry())
    result = agent.act(verify_state(
        candidate(command=reproduce, output="HTTP 500 SQL_SYNTAX_MARKER near quote")
    ))

    # Order: offline reproduction, then control (on clean state), then reproduction.
    assert calls == [control, reproduce]
    assert [c.command for c in result["commands"]] == [reproduce, control, reproduce]
    assert "network closed" in result["commands"][0].reason
    rated = [f for f in result["findings"] if f.severity != "info"]
    assert len(rated) == 1
    finding = rated[0]
    assert finding.severity == "high"
    assert finding.phase == "verify"
    assert "reproduced and verified by negative control" in finding.title
    assert finding.evidence is not None
    assert finding.evidence.status == "confirmed"
    assert finding.evidence.severity == "high"
    assert "SQL_SYNTAX_MARKER" in finding.evidence.excerpt
    assert finding.evidence.command == reproduce  # the real command, not a rewrite
    assert candidate()["hypothesis"] in finding.detail
    assert result["context"]["verification_results"][0]["status"] == "confirmed"
    assert result["context"]["verification_results"][0]["reason"] == "reproduced; control clean"


def test_verified_issues_reach_the_chain_timeline_and_audit_log(monkeypatch):
    paths = ("login", "search")  # two issues on one service
    use_llm(monkeypatch, ScriptedLLM([
        {"attack_input": "curl", "benign_input": "echo", "signal": "SIGNAL"} for p in paths
    ]))
    patch_shell(monkeypatch, {f"curl -s {p}": "SIGNAL" for p in paths})
    roe, settings = authorized_roe(), attack_settings()
    state = verify_state(*(
        candidate(command=f"curl -s {p}", target=f"http://10.0.0.5:8080/{p}", output="SIGNAL")
        for p in paths
    ))
    state.update(VerifierAgent(roe, settings, default_registry()).act(state))

    [host] = build_attack_chain(state["commands"])
    assert host.name == "10.0.0.5"
    issues = host.services["8080/tcp"].issues
    assert [i.confirmed for i in issues] == [True, True]
    assert {i.evidence.title.rsplit("/", 1)[-1] for i in issues} == set(paths)

    use_llm(monkeypatch, ScriptedLLM(["summary"]))
    report = ReporterAgent(roe, settings, default_registry()).act(state)["report"]
    audit = report[report.index("## Command audit log"):]
    assert audit.count("evidence: 1 confirmed") == 2
    rows = render_timeline_csv(EngagementRecord.from_state(state, roe, settings)).splitlines()
    column = rows[0].split(",").index("evidence_confirmed")
    assert sorted(row.split(",")[column] for row in rows[1:]) == ["0"] * 4 + ["1"] * 2


@pytest.mark.parametrize("target,location", [
    ("http://10.0.0.5:8080/a?b=1", "10.0.0.5 8080/tcp"),
    ("https://app.example.test/x", "app.example.test 443/tcp"),
    ("http://app.example.test", "app.example.test 80/tcp"),
    ("app.example.test:8443", "app.example.test 8443/tcp"),
    ("http://[fd00::5]:8080/", "fd00::5 8080/tcp"),
    ("fd00::5", "fd00::5"),
    ("app.example.test", "app.example.test"),
])
def test_verified_location_has_the_form_scanners_report(target, location):
    assert _location(target) == location


def test_verify_reproduction_without_signal_stays_unverified(monkeypatch):
    reproduce = "curl -s a"
    llm = ScriptedLLM([{
        "attack_input": "a", "benign_input": "b", "signal": "MISSING_SIGNAL",
    }])
    use_llm(monkeypatch, llm)
    calls = patch_shell(monkeypatch, {reproduce: "nothing relevant"})
    agent = VerifierAgent(authorized_roe(), attack_settings(), default_registry())
    result = agent.act(verify_state(candidate(output="earlier MISSING_SIGNAL output")))

    # The control (clean "ok") runs first, then the reproduction lacks the signal.
    assert calls == ["curl -s b", reproduce]
    assert all(f.severity == "info" for f in result["findings"])
    results = result["context"]["verification_results"]
    assert [r["status"] for r in results] == ["unverified"]
    assert "did not contain" in results[0]["reason"]
    assert any("Unverified candidate" in f.title for f in result["findings"])


def test_verify_control_containing_signal_stays_unverified(monkeypatch):
    reproduce = "curl -s a"
    control = "curl -s b"
    llm = ScriptedLLM([{
        "attack_input": "a", "benign_input": "b", "signal": "LEAK_MARKER",
    }])
    use_llm(monkeypatch, llm)
    calls = patch_shell(monkeypatch, {
        reproduce: "LEAK_MARKER", control: "also LEAK_MARKER",
    })
    agent = VerifierAgent(authorized_roe(), attack_settings(), default_registry())
    result = agent.act(verify_state(candidate(output="earlier LEAK_MARKER output")))

    assert calls == [control]  # the control fails first, so the reproduction never runs
    assert all(f.severity == "info" for f in result["findings"])
    results = result["context"]["verification_results"]
    assert results[0]["status"] == "unverified"
    assert "also appeared in the negative control" in results[0]["reason"]


@pytest.mark.parametrize("plan,needle", [
    ({"benign_input": "b", "signal": "XYZ"}, "missing attack_input"),
    ({"attack_input": "a", "signal": "XYZ"}, "missing benign_input"),
    ({"attack_input": "a", "benign_input": "a", "signal": "XYZ"},
     "identical to the attack input"),
    ({"attack_input": "Z", "benign_input": "b", "signal": "XYZ"}, "not a substring"),
    ({"attack_input": "a", "benign_input": "b", "signal": "XY"}, "at least 3 characters"),
])
def test_verify_invalid_plan_stays_unverified(monkeypatch, plan, needle):
    llm = ScriptedLLM([plan])
    use_llm(monkeypatch, llm)
    calls = patch_shell(monkeypatch)
    agent = VerifierAgent(authorized_roe(), attack_settings(), default_registry())
    result = agent.act(verify_state(candidate()))  # command "curl -s a"
    assert calls == []
    assert result["context"]["verification_results"][0]["status"] == "unverified"
    assert needle in result["context"]["verification_results"][0]["reason"]
    assert all(f.severity == "info" for f in result["findings"])


def test_verify_candidate_without_a_command_stays_unverified(monkeypatch):
    no_llm = ScriptedLLM([])  # the plan is never requested
    use_llm(monkeypatch, no_llm)
    calls = patch_shell(monkeypatch)
    agent = VerifierAgent(authorized_roe(), attack_settings(), default_registry())
    result = agent.act(verify_state(candidate(command="")))
    assert calls == [] and no_llm.calls == []
    outcome = result["context"]["verification_results"][0]
    assert outcome["status"] == "unverified"
    assert "no recorded command" in outcome["reason"]


def test_verify_non_json_and_unknown_playbook_stay_unverified(monkeypatch):
    llm = ScriptedLLM(["not json", "still not json"])
    use_llm(monkeypatch, llm)
    calls = patch_shell(monkeypatch)
    agent = VerifierAgent(authorized_roe(), attack_settings(), default_registry())
    result = agent.act(verify_state(candidate()))
    assert calls == []
    assert result["context"]["verification_results"][0]["status"] == "unverified"
    assert "did not return a JSON object" in result["context"]["verification_results"][0]["reason"]
    assert len(llm.calls) == 2

    no_llm = ScriptedLLM([])
    use_llm(monkeypatch, no_llm)
    agent = VerifierAgent(authorized_roe(), attack_settings(), default_registry())
    result = agent.act(verify_state(candidate(playbook="phishing")))
    assert "unknown playbook" in result["context"]["verification_results"][0]["reason"]
    assert no_llm.calls == []


def test_verify_command_cap_leaves_the_reproduction_unrun(monkeypatch):
    control = "curl -s b"
    llm = ScriptedLLM([{
        "attack_input": "a", "benign_input": "b", "signal": "SIGNAL",
    }])
    use_llm(monkeypatch, llm)
    calls = patch_shell(monkeypatch, {control: "clean page"})
    agent = VerifierAgent(
        authorized_roe(), attack_settings(max_commands=2), default_registry()
    )
    result = agent.act(verify_state(candidate(output="earlier SIGNAL output")))
    # Budget covers the offline check and the control, leaving the reproduction unrun.
    assert calls == [control]
    reason = result["context"]["verification_results"][0]["reason"]
    assert result["context"]["verification_results"][0]["status"] == "unverified"
    assert "no command budget was left for the reproduction" in reason
    assert all(f.severity == "info" for f in result["findings"])
    assert any("Stopped because" in f.detail for f in result["findings"])


@pytest.mark.parametrize("offline,control,needle", [
    # The reproduction prints the signal itself, or reads it from an old file.
    (("SIGNAL", 0), ("clean page", 0), "without reaching the target"),
    # A control that failed or stayed silent never showed a clean response.
    (("", 7), ("curl: (7) failed to connect", 7), "did not complete (exit code 7)"),
    (("", 7), ("command timed out", 124), "did not complete (exit code 124)"),
])
def test_verify_rejects_a_meaningless_experiment(monkeypatch, offline, control, needle):
    use_llm(monkeypatch, ScriptedLLM([{
        "attack_input": "a", "benign_input": "b", "signal": "SIGNAL",
    }]))

    without_network = offline

    def fake_run_shell(self, command, offline=False):
        if offline:
            output, code = without_network
        else:
            output, code = ("SIGNAL", 0) if command == "curl -s a" else control
        return SandboxResult(command, code, output, "")

    monkeypatch.setattr("nemesis.tools.sandbox.Sandbox.run_shell", fake_run_shell)
    agent = VerifierAgent(authorized_roe(), attack_settings(), default_registry())
    result = agent.act(verify_state(candidate(output="earlier SIGNAL output")))
    outcome = result["context"]["verification_results"][0]
    assert outcome["status"] == "unverified"
    assert needle in outcome["reason"]
    assert all(f.severity == "info" for f in result["findings"])


def test_verify_confirms_when_the_control_completes_but_prints_nothing(monkeypatch):
    # A filtered exploit (e.g. ... | grep FLAG) prints only the signal line, so a
    # neutralized control legitimately prints nothing; that is still a clean control.
    use_llm(monkeypatch, ScriptedLLM([{
        "attack_input": "a", "benign_input": "b", "signal": "SIGNAL",
    }]))

    def fake_run_shell(self, command, offline=False):
        if offline:
            return SandboxResult(command, 0, "", "")
        out = "SIGNAL" if command == "curl -s a" else ""
        return SandboxResult(command, 0, out, "")

    monkeypatch.setattr("nemesis.tools.sandbox.Sandbox.run_shell", fake_run_shell)
    agent = VerifierAgent(authorized_roe(), attack_settings(), default_registry())
    result = agent.act(verify_state(candidate(output="earlier SIGNAL output")))
    assert result["context"]["verification_results"][0]["status"] == "confirmed"


@pytest.mark.parametrize("control_has_signal", [False, True])
def test_verify_reads_the_middle_of_long_output(monkeypatch, control_has_signal):
    page = "x" * 9000 + "SIGNAL" + "y" * 9000
    use_llm(monkeypatch, ScriptedLLM([{
        "attack_input": "a", "benign_input": "b", "signal": "SIGNAL",
    }]))
    patch_shell(monkeypatch, {
        "curl -s a": page, "curl -s b": page if control_has_signal else "z" * 18000,
    })
    agent = VerifierAgent(authorized_roe(), attack_settings(), default_registry())
    result = agent.act(verify_state(candidate(output="earlier SIGNAL output")))
    outcome = result["context"]["verification_results"][0]
    if control_has_signal:
        assert "also appeared in the negative control" in outcome["reason"]
    else:
        assert outcome["status"] == "confirmed"
        assert "SIGNAL" in next(f for f in result["findings"] if f.evidence).evidence.excerpt


def test_verify_dry_run_never_executes_shell(monkeypatch):
    llm = ScriptedLLM([{
        "attack_input": "a", "benign_input": "b", "signal": "SIGNAL",
    }])
    use_llm(monkeypatch, llm)
    monkeypatch.setattr(
        "nemesis.tools.egress.EgressGuard.verify",
        lambda self: (_ for _ in ()).throw(AssertionError("dry-run must stay offline")),
    )
    agent = VerifierAgent(
        authorized_roe(), attack_settings(dry_run=True), default_registry()
    )
    result = agent.act(verify_state(candidate(output="earlier SIGNAL output")))
    assert len(result["commands"]) == 1
    record = result["commands"][0]
    assert record.allowed and not record.executed
    results = result["context"]["verification_results"]
    assert results[0]["status"] == "unverified"
    assert "dry-run" in results[0]["reason"]
    assert all(f.severity == "info" for f in result["findings"])


def test_verify_signal_must_appear_in_candidates_recorded_output(monkeypatch):
    llm = ScriptedLLM([{
        "attack_input": "a", "benign_input": "b", "signal": "INVENTED",
    }])
    use_llm(monkeypatch, llm)
    calls = patch_shell(monkeypatch)
    agent = VerifierAgent(authorized_roe(), attack_settings(), default_registry())
    result = agent.act(verify_state(candidate(output="unrelated output")))
    assert calls == []
    outcome = result["context"]["verification_results"][0]
    assert outcome["status"] == "unverified"
    assert "does not appear in the candidate" in outcome["reason"]
    assert all(f.severity == "info" for f in result["findings"])
