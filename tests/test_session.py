"""The operator's side of a run: events out, decisions and messages in."""

import io
import json
import os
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
