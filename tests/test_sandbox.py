import pytest

from nemesis.config import load_settings
from nemesis.roe import RulesOfEngagement, ScopeError
from nemesis.tools.sandbox import Sandbox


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
