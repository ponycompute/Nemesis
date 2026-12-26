from nemesis.agents.planner import ModelPlanner, SequentialPlanner
from nemesis.config import Profile, load_settings
from nemesis.graph import Engine
from nemesis.roe import RulesOfEngagement
from nemesis.state import CommandRecord
from nemesis.tools.sandbox import SandboxResult


def make_roe(**kw):
    base = dict(engagement="t", operator="op", in_scope=("scanme.example.com",))
    base.update(kw)
    return RulesOfEngagement.from_dict(base)


class FakeLLM:
    """Returns a canned response, to drive ModelPlanner deterministically."""

    def __init__(self, response: str):
        self.response = response
        self.calls = 0

    def complete(self, system, messages):
        self.calls += 1
        return self.response


# --- SequentialPlanner ---------------------------------------------------

def test_sequential_walks_phases_then_reports():
    p = SequentialPlanner()
    assert p.choose_next({"context": {}}) == "recon"
    assert p.choose_next({"context": {"recon_done": True}}) == "exploit"
    assert p.choose_next({"context": {"recon_done": True, "exploit_done": True}}) == "post_exploit"
    done = {"recon_done": True, "exploit_done": True, "post_exploit_done": True}
    assert p.choose_next({"context": done}) == "reporter"


# --- ModelPlanner parsing ------------------------------------------------

def _planner(response: str) -> ModelPlanner:
    return ModelPlanner(make_roe(), load_settings(planner="model", dry_run=True),
                        llm=FakeLLM(response))


def test_model_valid_choice():
    out = _planner('{"next": "recon", "reason": "map first"}').choose_next({"context": {}})
    assert out == "recon"


def test_model_report_choice_finishes():
    assert _planner('{"next": "report"}').choose_next({"context": {}}) == "reporter"


def test_model_choice_with_surrounding_text():
    out = _planner('Sure!\n{"next": "recon", "reason": "x"}\nthanks').choose_next({"context": {}})
    assert out == "recon"


def test_model_invalid_json_falls_back_to_sequential():
    # unparseable -> deterministic first remaining phase
    assert _planner("no json here").choose_next({"context": {}}) == "recon"


def test_model_out_of_bounds_choice_falls_back():
    # 'merge_to_prod' is not a valid phase -> fallback
    assert _planner('{"next": "merge_to_prod"}').choose_next({"context": {}}) == "recon"


def test_model_cannot_rerun_completed_phase():
    # recon already done; model tries to pick it again -> fallback skips to exploit
    out = _planner('{"next": "recon"}').choose_next({"context": {"recon_done": True}})
    assert out == "exploit"


# --- opt-in attack mode phases -------------------------------------------

def test_attack_sequential_walks_recon_attack_verify_post_exploit_then_report():
    p = SequentialPlanner(attack_mode=True)
    assert p.choose_next({"context": {}}) == "recon"
    assert p.choose_next({"context": {"recon_done": True}}) == "attack"
    assert p.choose_next({"context": {"recon_done": True, "attack_done": True}}) == "verify"
    assert p.choose_next({"context": {
        "recon_done": True, "attack_done": True, "verify_done": True,
    }}) == "post_exploit"
    assert p.choose_next({"context": {
        "recon_done": True, "attack_done": True, "verify_done": True,
        "post_exploit_done": True,
    }}) == "reporter"


def test_attack_model_planner_can_choose_attack_and_verify():
    roe = make_roe(allow_exploitation=True, max_intrusiveness=5)
    settings = load_settings(planner="model", attack_mode=True, dry_run=True)
    attack = ModelPlanner(roe, settings, llm=FakeLLM('{"next": "attack"}'))
    assert attack.choose_next({"context": {"recon_done": True}}) == "attack"
    verify = ModelPlanner(roe, settings, llm=FakeLLM('{"next": "verify"}'))
    assert verify.choose_next({
        "context": {"recon_done": True, "attack_done": True}
    }) == "verify"


def test_default_model_planner_rejects_attack_phases():
    # Attack phases are not available unless attack_mode is on; the model's
    # out-of-bounds choice falls back to the deterministic exploit phase.
    out = _planner('{"next": "attack"}').choose_next({"context": {"recon_done": True}})
    assert out == "exploit"


# --- what the model sees when it picks a phase ---------------------------

class RecordingLLM(FakeLLM):
    def complete(self, system, messages):
        self.prompt = messages[0]["content"]
        return super().complete(system, messages)


def _command(output: str, **kw) -> CommandRecord:
    base = dict(agent="recon", target="t", command="sslscan t:443", allowed=True,
                executed=True, exit_code=0, output=output)
    return CommandRecord(**{**base, **kw})


def _routing_prompt(commands: list[CommandRecord]) -> str:
    llm = RecordingLLM('{"next": "exploit"}')
    planner = ModelPlanner(make_roe(), load_settings(planner="model"), llm=llm)
    state = {"context": {"recon_done": True}, "commands": commands}
    assert planner.choose_next(state) == "exploit"
    return llm.prompt


def test_phase_choice_sees_what_recon_found():
    # Recon findings are all INFO, so without the output it looks like nothing was found.
    prompt = _routing_prompt([_command("TLSv1.2 vulnerable to heartbleed")])
    assert "$ sslscan t:443" in prompt
    assert "vulnerable to heartbleed" in prompt


def test_phase_choice_leaves_out_blocked_commands():
    blocked = _command("", command="nikto -h t", allowed=False, executed=False)
    assert "nikto" not in _routing_prompt([blocked])


def test_phase_choice_shares_a_bounded_amount_of_output():
    prompt = _routing_prompt([_command("x" * 4000, command=f"nmap h{i}") for i in range(40)])
    assert all(f"$ nmap h{i}\n" in prompt for i in range(40))
    assert prompt.count("x" * 600) == 40
    assert len(prompt) < 30_000


# --- end-to-end ----------------------------------------------------------

def test_engine_model_planner_dry_run_completes():
    # EchoLLM (dry-run) yields no valid JSON, so ModelPlanner safely falls back
    # to the deterministic pipeline and the run still terminates with a report.
    settings = load_settings(profile=Profile.TEST, dry_run=True, planner="model")
    state = Engine(make_roe(), settings).run("obj")
    assert state["phase"] == "done"
    assert "Nemesis Engagement Report" in state["report"]


# --- when the model cannot be used -----------------------------------------

class BrokenLLM:
    def complete(self, system, messages):
        raise RuntimeError("no such model")


def test_fallback_reason_is_kept_until_taken():
    p = ModelPlanner(make_roe(), load_settings(planner="model"), llm=BrokenLLM())
    assert p.choose_next({"context": {}}) == "recon"
    assert p.take_fallbacks() == ["the model call failed (RuntimeError: no such model)"]
    assert p.take_fallbacks() == []


def test_unusable_model_still_yields_a_report_that_says_so(monkeypatch):
    monkeypatch.setattr("nemesis.agents.base.make_llm", lambda role, settings: BrokenLLM())
    monkeypatch.setattr("nemesis.agents.planner.make_llm", lambda role, settings: BrokenLLM())
    monkeypatch.setattr("nemesis.tools.sandbox.Sandbox.run",
                        lambda self, command: SandboxResult(command, 0, "output", ""))
    state = Engine(make_roe(), load_settings(planner="model")).run("obj")
    assert any(c.executed for c in state["commands"])
    assert "Planner fallback" in state["report"]
    assert "No model commentary" in state["report"]
    assert "## Command audit log" in state["report"]
