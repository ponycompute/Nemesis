"""The per-tool loop: what is offered, what is chosen, and what bounds it."""

import json

import pytest

from nemesis.agents import base
from nemesis.agents.planner import Action, ModelPlanner, SequentialPlanner
from nemesis.config import load_settings
from nemesis.graph import Engine
from nemesis.llm import EchoLLM
from nemesis.roe import RulesOfEngagement
from nemesis.tools.catalog import load_default_catalog
from nemesis.tools.discovery import live_hosts, reached_nothing
from nemesis.tools.sandbox import Sandbox, SandboxResult

# The format nmap prints, with documentation addresses.
SWEEP = """Starting Nmap 7.94SVN ( https://nmap.org ) at 2026-12-26 05:30 UTC
Nmap scan report for 203.0.113.7
Host is up (0.00012s latency).
Nmap scan report for evil.test (203.0.113.9)
Host is up (0.00010s latency).
Nmap scan report for 198.51.100.4
Host is up (0.00010s latency).
Nmap done: 256 IP addresses (3 hosts up) scanned in 2.43 seconds
"""
PORTS = """Nmap scan report for 203.0.113.7
Host is up (0.00012s latency).
PORT   STATE  SERVICE VERSION
80/tcp open   http    nginx
Nmap scan report for 203.0.113.8
Host is up.
22/tcp closed ssh
"""


def make_roe(**kw):
    base_ = dict(engagement="t", operator="op", in_scope=["a.example.com"],
                 allow_exploitation=True, max_intrusiveness=5)
    return RulesOfEngagement.from_dict(base_ | kw)


def dry_run(roe=None, **settings):
    return Engine(roe or make_roe(), load_settings(dry_run=True, **settings)).run("obj")


def pairs(state):
    return [(c.tool, c.target) for c in state["commands"]]


# --- which actions are offered ---------------------------------------------

def test_every_applicable_tool_runs_on_every_host():
    state = dry_run(make_roe(in_scope=["a.example.com", "b.example.com"]))
    used = pairs(state)
    assert len(used) == len(set(used)) == 12
    assert {t for t, _ in used} == {t.name for t in load_default_catalog().all()} - {
        "host_discovery"  # only useful on a range
    }
    assert all(c.allowed for c in state["commands"])


def test_range_goes_only_to_tools_that_take_one():
    state = dry_run(make_roe(in_scope=["203.0.113.0/24"]))
    assert [t for t, _ in pairs(state)] == ["host_discovery", "port_scan", "vuln_scan"]


def test_withheld_tool_is_recorded_once_as_blocked():
    state = dry_run(make_roe(in_scope=["a.example.com", "b.example.com"], max_intrusiveness=1))
    blocked = [c for c in state["commands"] if not c.allowed]
    assert [c.tool for c in blocked] == ["dir_enum", "vuln_scan", "web_scan"]
    assert all("intensity" in c.reason for c in blocked)


def test_wildcard_only_scope_runs_nothing():
    state = dry_run(make_roe(in_scope=["*.example.com"]))
    assert state["commands"] == []
    assert "wildcard cannot be scanned" in state["report"]


# --- hosts found in a range ------------------------------------------------

def test_live_hosts_reads_addresses_only():
    assert live_hosts("nmap -sn x", SWEEP) == ["203.0.113.7", "203.0.113.9", "198.51.100.4"]
    assert live_hosts("nmap -sV -Pn x", PORTS) == ["203.0.113.7"]
    assert live_hosts("whatweb x", SWEEP) == []


def test_discovered_hosts_are_tested_only_if_in_scope(monkeypatch):
    executed = []

    def fake_exec(self, command):
        executed.append(command)
        return SandboxResult(command, 0, SWEEP if "-sn" in command else "", "")

    monkeypatch.setattr(Sandbox, "_exec", fake_exec)
    for name in ("verify", "apply", "close"):
        monkeypatch.setattr(f"nemesis.tools.egress.EgressGuard.{name}", lambda *a: None)
    monkeypatch.setattr(base, "make_llm", EchoLLM)
    roe = make_roe(in_scope=["203.0.113.0/24"], out_of_scope=["203.0.113.9"])
    Engine(roe, load_settings(dry_run=False)).run("obj")
    # Found in recon, and still known in the exploit phase.
    assert "whatweb 203.0.113.7" in executed
    assert "nikto -h 203.0.113.7" in executed
    # 203.0.113.9 is excluded and 198.51.100.4 was never in scope.
    assert not any(h in c for c in executed for h in ("evil.test", "198.51.100.4"))
    assert not any(c.split()[-1] == "203.0.113.9" for c in executed)


# --- bounds ----------------------------------------------------------------

def test_command_cap_spans_phases_and_reports_what_was_left_out():
    state = dry_run(max_commands=2)
    assert len(state["commands"]) == 2
    left = [f for f in state["findings"] if "not run" in f.title]
    assert [f.phase for f in left] == ["recon", "exploit"]
    assert "limit of 2 commands" in left[0].detail and "dir_enum" in left[0].detail


# --- the model's choice ----------------------------------------------------

class ScriptedLLM:
    def __init__(self, *replies):
        self.replies = list(replies)
        self.prompts = []

    def complete(self, system, messages):
        self.prompts.append(messages[0]["content"])
        return self.replies.pop(0)


def choose(reply, actions):
    planner = ModelPlanner(make_roe(), load_settings(dry_run=True), llm=ScriptedLLM(reply))
    return planner.choose_action({}, "recon", actions)


@pytest.fixture
def actions():
    return [Action(t, "a.example.com") for t in load_default_catalog().for_phase("recon")]


def test_model_picks_a_numbered_action(actions):
    assert choose('Sure: {"run": 3, "reason": "web"}', actions) == actions[2]
    assert choose('{"run": "done"}', actions) is None


@pytest.mark.parametrize("reply", [
    "no json", "[1]", '{"run": 0}', '{"run": 99}', '{"run": -1}', '{"run": true}',
    '{"run": "nmap evil.test"}', '{"run": {"target": "evil.test"}}', "{}",
])
def test_invalid_choice_falls_back_to_the_first_action(actions, reply):
    assert choose(reply, actions) == SequentialPlanner().choose_action({}, "recon", actions)


def test_model_sees_results_and_can_end_the_phase_early():
    engine = Engine(make_roe(), load_settings(dry_run=True, planner="model"))
    llm = ScriptedLLM(json.dumps({"run": 2}), json.dumps({"run": "done"}))
    recon = engine.agents["recon"]
    recon.planner.llm = llm
    update = recon.act({"objective": "obj"})
    assert [c.tool for c in update["commands"]] == ["http_fingerprint"]
    assert "whatweb a.example.com" in llm.prompts[1]
    assert "http_fingerprint" not in llm.prompts[1].split("Available checks:")[1]
    assert "the planner ended the phase" in update["findings"][-1].detail


# --- checks that reached nothing -------------------------------------------

FFUF = ":: Progress: [4614/4614] :: Job [1/1] :: 0 req/sec :: Duration: [0:00:00] :: Errors: {} ::"


@pytest.mark.parametrize("command, output", [
    ("whatweb h", 'ERROR Opening: http://h - Connection refused - connect(2) for "h" port 80'),
    ("sslscan h", "ERROR: Could not open a connection to host h (h) on port 443 (connect: x)."),
    ("nikto -h h", "- Nikto v2.1.5\n+ No web server found on h:80\n+ 0 host(s) tested"),
    ("ffuf -u http://h/FUZZ", FFUF.format(4614)),
    # ffuf 2.3, in Kali, prints its progress without separators when piped.
    ("ffuf -u http://h/FUZZ", FFUF.format(4375).replace("[4614/", "[4415/") + FFUF.format(4614)),
    ("nmap -sn h", "Nmap done: 1 IP address (0 hosts up) scanned in 3.02 seconds"),
])
def test_tool_that_could_not_connect_is_not_reported_as_completed(monkeypatch, command, output):
    assert reached_nothing(command, output)
    monkeypatch.setattr(Sandbox, "run", lambda self, c: SandboxResult(c, 0, "", output))
    agent = Engine(make_roe(in_scope=["h"]), load_settings()).agents["recon"]
    assert agent.run_command({}, command).outcome == "reached no service"


@pytest.mark.parametrize("command, output", [
    ("nikto -h h", "+ 6544 items checked: 0 error(s)\n+ 1 host(s) tested"),
    ("ffuf -u http://h/FUZZ", FFUF.format(0)),
    ("ffuf -u http://h/FUZZ", FFUF.format(14)),
    ("nmap -sV -Pn h", PORTS),
    ("curl http://h", "ERROR Opening: "),
])
def test_tool_that_connected_is_not_called_unreachable(command, output):
    assert not reached_nothing(command, output)
