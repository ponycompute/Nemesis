import subprocess

import pytest

from nemesis.config import load_settings
from nemesis.roe import RulesOfEngagement, ScopeError
from nemesis.tools.sandbox import Sandbox, SandboxResult, clip, plain_text


def make_sandbox():
    roe = RulesOfEngagement.from_dict(
        dict(engagement="t", operator="op", in_scope=("*.example.com",),
             out_of_scope=("secret.example.com",))
    )
    return Sandbox(roe, load_settings(dry_run=True))


def test_extract_targets():
    assert Sandbox.extract_targets("nmap -sV -Pn www.example.com") == ["www.example.com"]
    # flags and wordlist paths are not treated as targets
    assert "FUZZ" not in Sandbox.extract_targets(
        "ffuf -u http://app.example.com/FUZZ -w /usr/share/words"
    )


def test_in_scope_command_allowed():
    sb = make_sandbox()
    allowed, _ = sb.check("nmap -sV www.example.com")
    assert allowed


def test_out_of_scope_command_blocked():
    sb = make_sandbox()
    allowed, reason = sb.check("nmap -sV evil.test")
    assert not allowed and "out of scope" in reason


def test_excluded_host_blocked():
    sb = make_sandbox()
    allowed, _ = sb.check("nmap secret.example.com")
    assert not allowed


def test_no_target_default_deny():
    sb = make_sandbox()
    allowed, reason = sb.check("whoami")
    assert not allowed and "no identifiable target" in reason


def test_run_raises_on_out_of_scope():
    sb = make_sandbox()
    with pytest.raises(ScopeError):
        sb.run("nmap evil.test")


def test_dry_run_does_not_execute():
    sb = make_sandbox()
    result = sb.run("nmap www.example.com")
    assert result.exit_code == 0
    assert result.stdout.startswith("[dry-run]")


# --- scope gate regressions ---------------------------------------------


def make_mixed_sandbox():
    roe = RulesOfEngagement.from_dict(
        dict(engagement="t", operator="op",
             in_scope=("app.example.test", "*.lab.example.test", "10.0.0.0/24"),
             out_of_scope=("secret.lab.example.test", "10.0.0.1"))
    )
    return Sandbox(roe, load_settings(dry_run=True))


@pytest.mark.parametrize("command", [
    # ranges wider than the approved one, or covering an exclusion
    "nmap 10.0.0.0/8",
    "nmap 10.0.0.0/24",
    "nmap 10.0.0.0-255",
    "nmap app.example.test/24",
    # hosts carried by options
    "nmap app.example.test --proxies=other.test",
    "nmap app.example.test --proxies http://other.test:8080",
    "nikto -h app.example.test -useproxy=http://other.test",
    "nikto -hother.test",
    "nmap -iL targets app.example.test",
    "nmap -iLtargets app.example.test",
    # extra targets the old pattern did not recognise
    "nmap app.example.test localhost",
    "nmap app.example.test intranet",
    "nmap app.example.test 2001:db8::1",
    "nmap app.example.test 2130706433",
    "nmap app.example.test 0x7f000001",
    # shell syntax and wrappers
    "nmap 10.0.0.5 && echo second",
    "nmap 10.0.0.5; echo second",
    "nmap 10.0.0.5 | tee out",
    "nmap 10.0.0.5 $(echo second)",
    "bash -c 'nmap 10.0.0.5'",
    "nmap 'unterminated",
    # URLs whose real host is not the approved one
    "curl http://app.example.test@other.test/",
    "curl http://other.test/app.example.test",
    "curl http://other.test/x.lab.example.test",
    # exclusions in other spellings
    "nmap secret.lab.example.test.",
    "nmap SECRET.lab.example.test",
    "nmap ::ffff:10.0.0.1",
    "ffuf -u http://FUZZ.lab.example.test/ -w /words",
])
def test_scope_gate_refuses(command):
    sb = make_mixed_sandbox()
    allowed, _ = sb.check(command)
    assert not allowed
    with pytest.raises(ScopeError):
        sb.run(command)


@pytest.mark.parametrize("command", [
    "nmap -sV -Pn app.example.test",
    "nmap -sn 10.0.0.128/25",
    "nmap -p 80,443 --script vuln 10.0.0.5",
    "nmap --script=vuln 10.0.0.5 10.0.0.6",
    "whatweb https://web.lab.example.test:8443/login",
    "sslscan app.example.test:443",
    "ffuf -u http://app.example.test/FUZZ -w /usr/share/words.txt",
    "nikto -h app.example.test",
])
def test_scope_gate_still_allows_in_scope_commands(command):
    allowed, reason = make_mixed_sandbox().check(command)
    assert allowed, reason


def test_command_runs_as_argv_without_a_shell(monkeypatch):
    calls = []

    def fake_run(argv, **kwargs):
        calls.append(argv)
        return subprocess.CompletedProcess(argv, 0, b"", b"")

    monkeypatch.setattr("nemesis.tools.sandbox.subprocess.run", fake_run)
    sb = make_mixed_sandbox()
    sb._exec("nmap -sV 10.0.0.5")
    assert calls == [
        ["docker", "exec", sb.settings.sandbox_container,
         "timeout", "--kill-after=5", "300", "nmap", "-sV", "10.0.0.5"]
    ]


@pytest.mark.parametrize("code", [124, 137])
def test_timed_out_command_keeps_its_partial_output(monkeypatch, code):
    monkeypatch.setattr(
        "nemesis.tools.sandbox.subprocess.run",
        lambda argv, **kw: subprocess.CompletedProcess(argv, code, b"80/tcp open", b""),
    )
    result = make_mixed_sandbox()._exec("nmap -sV 10.0.0.5")
    assert result.exit_code == code
    assert "80/tcp open" in result.output
    assert "timed out after 300s" in result.output


def test_clip_keeps_the_start_and_the_end_within_the_limit():
    text = "START" + "x" * 5000 + "END"
    clipped = clip(text, 200)
    assert len(clipped) == 200
    assert clipped.startswith("START") and clipped.endswith("END")
    assert "5008 characters in all" in clipped
    assert clip("short", 200) == "short"
    assert clip(text, 10) == text[:10]  # no room for the marker


def test_plain_text_drops_control_sequences_and_overwritten_progress():
    raw = b"\x1b[31mERROR\x1b[0m\r\n:: 1/9 ::\r\x1b[2K:: 9/9 ::\nend\r\n\x1b]0;title\x07x\xff"
    assert plain_text(raw) == "ERROR\n:: 9/9 ::\nend\nx\ufffd"


# --- opt-in free shell ----------------------------------------------------


def make_shell_sandbox(**overrides):
    roe_kw = dict(
        engagement="t", operator="op", in_scope=("10.0.0.0/24",),
        allow_exploitation=True, max_intrusiveness=4,
    )
    roe_kw.update(overrides.pop("roe", {}))
    settings_kw = dict(attack_mode=True, dry_run=True)
    settings_kw.update(overrides.pop("settings", {}))
    return Sandbox(RulesOfEngagement.from_dict(roe_kw), load_settings(**settings_kw))


@pytest.mark.parametrize("settings,roe,needle", [
    ({"attack_mode": False}, {}, "disabled"),
    ({"attack_mode": True}, {"allow_exploitation": False}, "allow_exploitation"),
    ({"attack_mode": True}, {"max_intrusiveness": 3}, "max_intrusiveness >= 4"),
])
def test_shell_gate_requires_both_attack_settings_and_roe(settings, roe, needle):
    sb = make_shell_sandbox(settings=settings, roe=roe)
    allowed, reason = sb.check_shell("curl http://10.0.0.5/")
    assert not allowed and needle in reason
    with pytest.raises(ScopeError, match=needle):
        sb.run_shell("curl http://10.0.0.5/")


def test_shell_gate_accepts_authorized_command_and_refuses_empty():
    sb = make_shell_sandbox()
    allowed, _ = sb.check_shell("curl -s http://10.0.0.5/ && echo done")
    assert allowed
    assert not sb.check_shell("   ")[0]


def test_shell_dry_run_does_not_touch_egress_or_docker(monkeypatch):
    sb = make_shell_sandbox()
    monkeypatch.setattr(
        "nemesis.tools.egress.EgressGuard.verify",
        lambda self: (_ for _ in ()).throw(AssertionError("dry-run must stay offline")),
    )
    result = sb.run_shell("curl -s http://10.0.0.5/")
    assert result.exit_code == 0
    assert result.stdout.startswith("[dry-run]")


def test_shell_exec_uses_bin_sh_c_with_explicit_argv(monkeypatch):
    calls = []

    def fake_run(argv, **kwargs):
        calls.append(argv)
        return subprocess.CompletedProcess(argv, 0, b"ok", b"")

    monkeypatch.setattr("nemesis.tools.sandbox.subprocess.run", fake_run)
    sb = make_shell_sandbox()
    command = "curl -s 'http://10.0.0.5/?a=1' | head -c 20"
    result = sb._exec_shell(command)
    assert result.stdout == "ok"
    assert calls == [[
        "docker", "exec", sb.settings.sandbox_container,
        "timeout", "--kill-after=5", "300",
        "/bin/sh", "-c", command,
    ]]


def test_shell_opens_the_whole_scope_and_closes_it_afterwards():
    class FakeEgress:
        def __init__(self):
            self.applied = []
            self.closed = 0

        def verify(self):
            pass

        def apply(self, policy):
            self.applied.append(policy)

        def close(self):
            self.closed += 1

    sb = make_shell_sandbox(
        roe={"in_scope": ("10.0.0.0/24", "10.1.0.0/24"), "out_of_scope": ("10.0.0.1",)},
        settings={"dry_run": False},
    )
    fake = FakeEgress()
    sb.egress = fake
    sb._exec_shell = lambda command: SandboxResult(command, 0, "done", "")

    result = sb.run_shell("nmap 10.0.0.5")
    assert result.exit_code == 0
    assert len(fake.applied) == 1
    policy = fake.applied[0]
    assert any(str(n) == "10.1.0.0/24" for n in policy.networks)
    assert not any(str(n) == "10.0.0.1/32" for n in policy.networks)
    assert fake.closed == 1

    sb.run_shell("curl http://10.0.0.5/", offline=True)
    assert fake.applied[1].networks == ()
    assert fake.closed == 2


def test_shell_closes_egress_even_when_execution_raises():
    class FakeEgress:
        def __init__(self):
            self.closed = 0

        def verify(self):
            pass

        def apply(self, policy):
            pass

        def close(self):
            self.closed += 1

    sb = make_shell_sandbox(settings={"dry_run": False})
    fake = FakeEgress()
    sb.egress = fake

    def boom(command):
        raise RuntimeError("docker exec failed")

    sb._exec_shell = boom
    with pytest.raises(RuntimeError):
        sb.run_shell("curl http://10.0.0.5/")
    assert fake.closed == 1
