import subprocess

import pytest

from nemesis.config import load_settings
from nemesis.roe import RulesOfEngagement, ScopeError
from nemesis.tools.sandbox import Sandbox, plain_text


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


def test_plain_text_drops_control_sequences_and_overwritten_progress():
    raw = b"\x1b[31mERROR\x1b[0m\r\n:: 1/9 ::\r\x1b[2K:: 9/9 ::\nend\r\n\x1b]0;title\x07x\xff"
    assert plain_text(raw) == "ERROR\n:: 9/9 ::\nend\nx\ufffd"
    # Some ffuf versions redraw with escape sequences alone.
    assert plain_text(b"1/9\x1b[2K5/9\x1b[2K\x1b[0G9/9\n") == "9/9\n"
