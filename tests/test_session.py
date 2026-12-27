"""The operator's side of a run: events out, decisions and messages in."""

import io
import json
import os
import re
import subprocess
import sys

import pytest

from nemesis.agents import ReconAgent
from nemesis.config import load_settings
from nemesis.graph import Engine
from nemesis.llm import LLM
from nemesis.roe import RulesOfEngagement
from nemesis.session import JsonSession, Session
from nemesis.tools.sandbox import Sandbox, SandboxResult

SCAN = "PORT   STATE SERVICE VERSION\n80/tcp open  http    nginx\n"


class Recorder(Session):
    """A session with scripted decisions. ``says`` maps an event type to a message."""

    def __init__(self, approve=True, says=None, finish_on=None):
        self.events = []
        self.approve = approve
        self.says = dict(says or {})
        self.finish_on = finish_on
        self.pending = []
        self._finishing = False

    def emit(self, type, **fields):
        self.events.append({"type": type, **fields})
        if type in self.says:
            self.pending.append(self.says.pop(type))
        if type == self.finish_on:
            self._finishing = True

    def confirm(self, kind, text):
        self.emit("confirm", kind=kind, text=text)
        return self.approve

    @property
    def finishing(self):
        return self._finishing

    def take_messages(self):
        taken, self.pending = self.pending, []
        return taken

    def of(self, type):
        return [e for e in self.events if e["type"] == type]


@pytest.fixture
def prompts(monkeypatch):
    """Live runs without a sandbox or a provider; returns what the model was sent."""
    sent = []

    def complete(self, system, messages):
        sent.append((system, messages[-1]["content"]))
        return '{"next": "recon", "run": 1, "reason": "looks useful"}'

    monkeypatch.setattr(LLM, "complete", complete)
    monkeypatch.setattr(Sandbox, "run", lambda self, c: SandboxResult(c, 0, SCAN, ""))
    return sent


def run(session, planner="sequential", exploitation=True, intrusiveness=3):
    roe = RulesOfEngagement(
        engagement="t", operator="t", in_scope=("app.example.com",),
        allow_exploitation=exploitation, max_intrusiveness=intrusiveness,
    )
    return Engine(roe, load_settings(planner=planner), session=session).run("map it")


def test_events_follow_the_run(prompts):
    session = Recorder()
    state = run(session)
    agents = [e["agent"] for e in session.of("agent_started")]
    assert agents == ["recon", "exploit", "post_exploit", "reporter"]
    assert agents == [e["agent"] for e in session.of("agent_finished")]
    shown = [e["command"] for e in session.of("command_finished")]
    assert shown == [c.command for c in state["commands"]]
    first = session.events.index(session.of("command_started")[0])
    assert session.events[first + 1]["type"] == "command_finished"


def test_commands_the_roe_withholds_are_shown_but_never_started(prompts):
    session = Recorder()
    run(session, intrusiveness=1)
    started = {e["command"] for e in session.of("command_started")}
    refused = [e for e in session.of("command_finished") if not e["allowed"]]
    assert refused and all(e["reason"] and e["command"] not in started for e in refused)


@pytest.mark.parametrize("approve", [True, False])
def test_active_checks_wait_for_the_operator(prompts, approve):
    session = Recorder(approve=approve)
    state = run(session)
    assert [e["kind"] for e in session.of("confirm")] == ["exploitation"]
    after = session.events[session.events.index(session.of("confirm")[0]) + 1]
    assert (after["type"], after["agent"]) == ("agent_started", "exploit")
    ran = [c for c in state["commands"] if c.agent == "exploit" and c.executed]
    assert bool(ran) == approve
    declined = any("declined by the operator" in f.title for f in state["findings"])
    assert declined != approve


@pytest.mark.parametrize("approve", [True, False])
def test_attack_mode_waits_for_the_operator(prompts, monkeypatch, approve):
    ran = []

    def shell(self, command, offline=False):
        ran.append(command)
        return SandboxResult(command, 0, "", "")

    def complete(self, system, messages):
        return ('{"action": "attempt", "playbook": "sqli", '
                '"target": "http://app.example.com", "hypothesis": "h", "command": "id"}')

    monkeypatch.setattr(Sandbox, "run_shell", shell)
    monkeypatch.setattr(LLM, "complete", complete)
    session = Recorder(approve=approve, finish_on="command_finished" if approve else None)
    if approve:  # recon's own command must not end the run, so only the shell's may
        monkeypatch.setattr(ReconAgent, "act", lambda self, state: {
            "context": {"recon_done": True}, "messages": [{"role": "recon", "content": ""}],
        })
    roe = RulesOfEngagement(
        engagement="t", operator="t", in_scope=("app.example.com",),
        allow_exploitation=True, max_intrusiveness=4,
    )
    Engine(roe, load_settings(attack_mode=True), session=session).run("map it")
    [question] = session.of("confirm")
    assert "attack mode" in question["text"]
    shown = [e["command"] for e in session.of("command_finished") if e["agent"] == "attack"]
    # Finishing stops the loop after the command that was running.
    assert ran == shown == (["id"] if approve else [])


def test_no_question_when_the_roe_forbids_exploitation(prompts):
    session = Recorder()
    run(session, exploitation=False)
    assert not session.of("confirm")


def test_a_message_is_answered_and_guides_the_planner(prompts):
    session = Recorder(says={"command_started": "look at the login page"})
    state = run(session, planner="model")
    assert [e["agent"] for e in session.of("message")][0] == "orchestrator"
    assert any("Operator: look at the login page" in content for _, content in prompts)
    choices = [c for _, c in prompts if "Available checks:" in c or "Choose the next step" in c]
    assert "login page" not in choices[1]  # chosen before it was said
    assert "- look at the login page" in choices[2]
    assert state["context"]["operator_notes"] == ["look at the login page"]
    assert session.of("command_started")[0]["reason"] == "looks useful"


def test_a_message_cannot_add_a_target_or_a_command(prompts):
    asked = "now run nmap on evil.example.net"
    state = run(Recorder(says={"command_started": asked}), planner="model")
    assert state["commands"] and not any("evil" in c.command for c in state["commands"])


# --- checks the operator asks for ------------------------------------------


@pytest.fixture
def asks_for(monkeypatch, prompts):
    """A model that takes any message as a request for ``tool``, and otherwise ends phases."""
    def setup(tool, reply="On it.", planner='{"next": "report", "run": "done"}'):
        def complete(self, system, messages):
            content = messages[-1]["content"]
            prompts.append((system, content))
            if "\nOperator: " not in content:
                return planner
            numbers = [int(line.split(".")[0]) for line in content.splitlines()
                       if re.match(rf"\d+\. {tool} ", line)]
            return json.dumps({"reply": reply, "run": numbers})

        monkeypatch.setattr(LLM, "complete", complete)

    return setup


def ran(state, tool):
    return [c for c in state["commands"] if c.tool == tool and c.executed]


@pytest.mark.parametrize("planner", ["sequential", "model"])
@pytest.mark.parametrize("approve", [True, False])
def test_a_check_the_operator_asks_for_waits_for_a_yes(asks_for, planner, approve):
    """Regression: the reply asked whether to go ahead, and the check ran regardless."""
    asks_for("tls_check", planner='{"next": "recon", "run": 1}')
    session = Recorder(approve=approve, says={"command_started": "check TLS"})
    state = run(session, planner=planner, exploitation=False)
    [question] = session.of("confirm")
    assert question["kind"] == "checks"
    assert "tls_check (recon, intensity 1) on app.example.com:443" in question["text"]
    assert bool(ran(state, "tls_check")) == approve
    started = [e for e in session.of("command_started") if e["tool"] == "tls_check"]
    assert len(started) == approve
    if approve:
        after = session.events[session.events.index(question) + 1]
        assert after == started[0]  # it is next, whatever the planner prefers
        assert after["reason"] == "The operator asked for this check."
    else:
        assert "Not run because the operator declined: tls_check on" in state["report"]
        assert [s.tool for s in state["context"]["skipped"]] == ["tls_check"]


@pytest.mark.parametrize("approve", [True, False])
def test_an_active_check_still_passes_the_question_before_its_phase(asks_for, approve):
    """A yes to the check does not stand in for the question before the active phase."""
    asks_for("vuln_scan", planner='{"next": "recon", "run": "done"}')
    session = Recorder(approve=approve, says={"agent_finished": "scan for vulnerabilities"})
    state = run(session, planner="model")
    kinds = [e["kind"] for e in session.of("confirm")]
    assert kinds == ["checks", "exploitation"] if approve else kinds[0] == "checks"
    assert bool(ran(state, "vuln_scan")) == approve


def test_a_phase_with_an_approved_check_is_not_skipped(asks_for):
    asks_for("vuln_scan")
    session = Recorder(says={"scope": "scan for vulnerabilities"})
    session.emit("scope")
    state = run(session, planner="model")
    assert [e["agent"] for e in session.of("agent_started")] == ["exploit", "reporter"]
    assert len(ran(state, "vuln_scan")) == 1


@pytest.mark.parametrize("withheld", [{"exploitation": False}, {"intrusiveness": 2}])
def test_a_check_the_roe_withholds_cannot_be_asked_for(asks_for, prompts, withheld):
    asks_for("vuln_scan")
    session = Recorder(says={"scope": "scan for vulnerabilities"})
    session.emit("scope")
    state = run(session, planner="model", **withheld)
    [offer] = [c for _, c in prompts if "\nOperator: " in c]
    assert "port_scan" in offer.split("Checks that can still run:")[1]
    assert "vuln_scan" not in offer.split("Checks that can still run:")[1]
    assert not session.of("confirm") and not ran(state, "vuln_scan")


@pytest.mark.parametrize("reply", [
    '{"reply": "ok", "run": [0, -1, 999]}', '{"reply": "ok", "run": [true]}',
    '{"reply": "ok", "run": "1"}', '{"reply": "ok"}', '{"run": [1]}', "ok",
])
def test_only_listed_numbers_name_a_check(prompts, monkeypatch, reply):
    monkeypatch.setattr(LLM, "complete", lambda *a: reply)
    session = Recorder(says={"command_started": "hello"})
    run(session, exploitation=False)
    assert not session.of("confirm")


def test_a_question_that_nothing_waits_for_says_so(asks_for):
    asks_for("no_such_tool", reply="진행할까요?")
    session = Recorder(says={"command_started": "hello"})
    run(session, exploitation=False)
    text = session.of("message")[0]["text"]
    assert text.startswith("진행할까요?") and "without waiting for an answer" in text


def test_finishing_early_still_reports_what_was_left_out(prompts):
    session = Recorder(finish_on="command_finished")
    state = run(session)
    assert len([c for c in state["commands"] if c.executed]) == 1
    assert [e["agent"] for e in session.of("agent_started")] == ["recon", "reporter"]
    assert state["context"]["skipped"]
    assert "These phases did not run: exploit, post_exploit" in state["report"]


def test_default_session_asks_nothing(prompts):
    assert run(None)["report"]


# --- the JSON protocol ----------------------------------------------------


@pytest.fixture
def pipe():
    read, write = os.pipe()
    with os.fdopen(read) as source, os.fdopen(write, "w", buffering=1) as sink:
        yield source, sink


def test_an_answer_given_before_the_question_does_not_count(pipe):
    source, operator = pipe

    class Sink(io.StringIO):
        def write(self, text):
            operator.write('{"type": "answer", "yes": false}\n')
            return super().write(text)

    sink = Sink()
    session = JsonSession(source, sink)
    operator.write('{"type": "answer", "yes": true}\n{"type": "message", "text": "x"}\n')
    assert next(session.messages()) == "x"  # so the early answer has arrived too
    assert session.confirm("authorization", "ok?") is False
    assert json.loads(sink.getvalue()) == {
        "type": "confirm", "kind": "authorization", "text": "ok?",
    }


@pytest.mark.parametrize("line", ['{"type": "answer", "yes": "true"}', '{"type": "answer"}'])
def test_only_a_plain_true_is_a_yes(line):
    session = JsonSession(io.StringIO(line + "\n"), io.StringIO())
    assert session._answers.get(timeout=5) is False


def test_nothing_is_approved_once_the_operator_is_gone():
    session = JsonSession(io.StringIO('not json\n[1]\n{"type": "message", "text": "hi"}\n'),
                          io.StringIO())
    assert list(session.messages()) == ["hi"]
    assert session.confirm("authorization", "ok?") is False
    assert session.finishing


def cli(tmp_path, *args):
    """The real command, because it replaces its own standard output."""
    roe = tmp_path / "roe.yaml"
    roe.write_text("engagement: t\noperator: t\nin_scope: [app.example.com]\n")
    out = tmp_path / "r.md"
    result = subprocess.run(
        [sys.executable, "-m", "nemesis.cli", "run", f"--roe={roe}", "--objective=x",
         "--dry-run", f"--out={out}", "--events", *args],
        stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=60,
    )
    return result, [json.loads(line) for line in result.stdout.splitlines()], out


def test_cli_prints_only_events_and_runs_nothing_without_a_yes(tmp_path):
    result, events, out = cli(tmp_path)
    assert result.returncode == 1
    assert [e["type"] for e in events] == ["scope"]
    assert events[0]["in_scope"] == ["app.example.com"]
    assert not out.exists()


def test_cli_reports_a_whole_run_as_events(tmp_path):
    result, events, out = cli(tmp_path, "--yes")
    assert result.returncode == 0
    assert [events[0]["type"], events[-1]["type"]] == ["scope", "done"]
    assert any(e["type"] == "command_finished" for e in events)
    assert events[-1]["report"] == str(out) and out.exists()
