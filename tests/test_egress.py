import ipaddress
import json
import subprocess

import pytest

from nemesis.config import load_settings
from nemesis.roe import RulesOfEngagement, ScopeError
from nemesis.tools.egress import EgressError, EgressGuard, EgressPolicy
from nemesis.tools.sandbox import Sandbox

DNS = {
    "app.example.test": ["8.8.8.8", "2001:4860:4860::8888"],
    "internal.example.test": ["10.0.0.7"],
    "excluded.example.test": ["8.8.8.8", "8.8.4.4"],
    "metadata.example.test": ["169.254.169.254"],
    "loopback.example.test": ["127.0.0.1"],
    "mapped.example.test": ["::ffff:127.0.0.1"],
    "empty.example.test": [],
}


def make_roe():
    return RulesOfEngagement.from_dict(
        dict(engagement="t", operator="op",
             in_scope=("*.example.test", "10.0.0.0/24"), out_of_scope=("8.8.4.4",))
    )


def policy(*targets):
    return EgressPolicy.for_targets(make_roe(), targets, resolve=lambda h: DNS[h])


def test_policy_opens_only_the_resolved_addresses():
    p = policy("http://app.example.test/login")
    assert [str(n) for n in p.networks] == ["8.8.8.8/32", "2001:4860:4860::8888/128"]
    assert "ip daddr { 8.8.8.8/32 } accept" in p.ruleset()
    assert "ip6 daddr { 2001:4860:4860::8888/128 } accept" in p.ruleset()
    assert "8.8.8.8 app.example.test\n" in p.hosts_file()


def test_policy_for_networks_and_approved_internal_hosts():
    p = policy("10.0.0.128/25", "internal.example.test")
    assert [str(n) for n in p.networks] == ["10.0.0.128/25", "10.0.0.7/32"]


def test_empty_policy_accepts_nothing_outbound():
    assert " accept" not in EgressPolicy().ruleset().split("chain output")[1]


@pytest.mark.parametrize("host", [
    "excluded", "metadata", "loopback", "mapped", "empty",
])
def test_hosts_resolving_outside_the_scope_are_refused(host):
    with pytest.raises(EgressError):
        policy(f"{host}.example.test")


def test_policy_refuses_out_of_scope_targets():
    with pytest.raises(ScopeError):
        policy("other.test")


def policy_with_exclusions(out_of_scope, *targets, in_scope=("10.0.0.0/24",)):
    roe = RulesOfEngagement.from_dict(dict(
        engagement="t", operator="op", in_scope=in_scope, out_of_scope=out_of_scope,
    ))

    def resolve(host):
        if host not in DNS:
            raise EgressError(f"cannot resolve {host}")
        return DNS[host]

    return EgressPolicy.for_targets(roe, targets, resolve=resolve)


@pytest.mark.parametrize("exclusion", [
    "internal.example.test", "http://internal.example.test/admin", "10.0.0.7:22",
])
def test_range_scan_is_kept_away_from_every_excluded_host(exclusion):
    networks = policy_with_exclusions((exclusion,), "10.0.0.0/24").networks
    assert not any(ipaddress.ip_address("10.0.0.7") in n for n in networks)
    assert sum(n.num_addresses for n in networks) == 255


@pytest.mark.parametrize("exclusion,target,needle", [
    ("internal.example.test", "10.0.0.7", "belongs to an out_of_scope entry"),
    ("internal.example.test", "http://10.0.0.7:8080", "belongs to an out_of_scope entry"),
    ("missing.example.test", "10.0.0.0/24", "cannot resolve out_of_scope host"),
    ("*.prod.example.test", "10.0.0.0/24", "cannot determine the addresses"),
])
def test_address_targets_that_may_be_an_excluded_host_are_refused(exclusion, target, needle):
    with pytest.raises(EgressError, match=needle):
        policy_with_exclusions((exclusion,), target)


@pytest.mark.parametrize("exclusion", ["10.0.0.7:22", "*.prod.example.test"])
def test_single_address_stays_testable_beside_a_narrower_or_unrelated_exclusion(exclusion):
    networks = policy_with_exclusions((exclusion,), "10.0.0.7").networks
    assert [str(n) for n in networks] == ["10.0.0.7/32"]


# --- applying policies --------------------------------------------------


class FakeDocker:
    """Records docker calls and answers ``inspect``."""

    def __init__(self, fail_on=None, **host_config):
        self.calls = []
        self.fail_on = fail_on
        self.host = {"NetworkMode": "container:abc", "Privileged": False,
                     "CapAdd": None, "CapDrop": ["ALL"], **host_config}

    def __call__(self, argv, input="", **kwargs):
        self.calls.append((argv[1:], input))
        if self.fail_on and self.fail_on in argv:
            return subprocess.CompletedProcess(argv, 1, "", "boom")
        out = ""
        if argv[1] == "inspect":
            out = json.dumps([{"Id": "abc"}, {"Id": "def", "HostConfig": self.host}])
        if not kwargs.get("text"):  # the sandbox reads the tool's raw bytes
            return subprocess.CompletedProcess(argv, 0, b"", b"")
        return subprocess.CompletedProcess(argv, 0, out, "")

    @property
    def commands(self):
        return [argv for argv, _ in self.calls if argv[:2] == ["exec", "nemesis-sandbox"]]

    @property
    def rulesets(self):
        return [stdin for argv, stdin in self.calls if "nft" in argv]


def run_with(monkeypatch, fake, command="nmap 10.0.0.5"):
    monkeypatch.setattr(subprocess, "run", fake)
    return Sandbox(make_roe(), load_settings(dry_run=False)).run(command)


def test_firewall_opens_for_the_command_and_closes_after(monkeypatch):
    fake = FakeDocker()
    run_with(monkeypatch, fake)
    order = ["nft" if "nft" in argv else "run" for argv, _ in fake.calls
             if "nft" in argv or argv in fake.commands]
    assert order == ["nft", "run", "nft"]
    assert "10.0.0.5/32" in fake.rulesets[0]
    assert fake.rulesets[1] == EgressPolicy().ruleset()


def test_firewall_closes_after_a_timeout(monkeypatch):
    fake = FakeDocker()

    def slow(argv, **kwargs):
        if argv[1:3] == ["exec", "nemesis-sandbox"]:
            raise subprocess.TimeoutExpired(argv, 1)
        return fake(argv, **kwargs)

    assert run_with(monkeypatch, slow).exit_code == 124
    assert fake.rulesets[-1] == EgressPolicy().ruleset()


@pytest.mark.parametrize("host_config", [
    {"NetworkMode": "docker_sandbox-net"},
    {"NetworkMode": "container:other"},
    {"Privileged": True},
    {"CapAdd": ["NET_ADMIN"]},
    {"CapDrop": None},
])
def test_unconfined_sandbox_is_refused(monkeypatch, host_config):
    fake = FakeDocker(**host_config)
    with pytest.raises(EgressError, match="not confined"):
        run_with(monkeypatch, fake)
    assert not fake.commands


@pytest.mark.parametrize("fail_on", ["inspect", "tee", "nft"])
def test_command_does_not_run_when_the_policy_cannot_be_applied(monkeypatch, fail_on):
    fake = FakeDocker(fail_on=fail_on)
    with pytest.raises(EgressError):
        run_with(monkeypatch, fake)
    assert not fake.commands


def test_missing_docker_is_refused(monkeypatch):
    def missing(*args, **kwargs):
        raise FileNotFoundError

    monkeypatch.setattr(subprocess, "run", missing)
    with pytest.raises(EgressError, match="docker not found"):
        EgressGuard(load_settings()).verify()


def test_dry_run_neither_resolves_nor_calls_docker(monkeypatch):
    def forbidden(*args, **kwargs):
        raise AssertionError("dry-run must stay offline")

    monkeypatch.setattr(subprocess, "run", forbidden)
    monkeypatch.setattr("nemesis.tools.egress.socket.getaddrinfo", forbidden)
    Sandbox(make_roe(), load_settings(dry_run=True)).run("nmap app.example.test")
