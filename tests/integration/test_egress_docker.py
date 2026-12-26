"""Checks the egress policy, and a whole engagement, against real containers.

Needs Docker and the images built from ``docker/docker-compose.yml``, and
recreates the ``nemesis-*`` containers. Run it with:

    NEMESIS_DOCKER_TESTS=1 pytest tests/integration
"""

import ipaddress
import os
import subprocess
from pathlib import Path

import pytest

from nemesis.benchmark import XbowRunner
from nemesis.config import load_settings
from nemesis.graph import Engine
from nemesis.roe import RulesOfEngagement
from nemesis.tools.egress import EgressPolicy
from nemesis.tools.evidence import extract_evidence
from nemesis.tools.sandbox import Sandbox

pytestmark = pytest.mark.skipif(
    os.environ.get("NEMESIS_DOCKER_TESTS") != "1", reason="set NEMESIS_DOCKER_TESTS=1"
)

COMPOSE = ["compose", "-p", "nemesis-test", "-f",
           str(Path(__file__).parents[2] / "docker" / "docker-compose.yml")]
NETWORK = "nemesis-test_sandbox-net"
IN, OUT = "nemesis-test-in", "nemesis-test-out"
VULNERABLE = "nemesis-test-vulnerable"
VULNERABLE_IMAGE = "vulhub/openssl:1.0.1c-with-nginx"  # a lab image with Heartbleed

# Serves its own name, redirects /go to the address given as an argument, and
# stores what is sent with PUT.
SERVER = """
import http.server, sys
files = {}
class H(http.server.BaseHTTPRequestHandler):
    def do_PUT(self):
        files[self.path] = self.rfile.read(int(self.headers["Content-Length"]))
        self.send_response(201)
        self.end_headers()
    def do_GET(self):
        go = self.path == "/go"
        self.send_response(302 if go else 200)
        if go:
            self.send_header("Location", f"http://{sys.argv[2]}:8000/")
        self.end_headers()
        self.wfile.write(files.get(self.path, sys.argv[1].encode()))
http.server.HTTPServer(("", 8000), H).serve_forever()
"""


def docker(*args, check=True):
    proc = subprocess.run(["docker", *args], capture_output=True, text=True, timeout=120)
    if check:
        assert proc.returncode == 0, proc.stderr
    return proc


def serve(name, redirect_to="-"):
    docker("run", "-d", "--rm", "--name", name, "--network", NETWORK,
           "python:3.12-alpine", "python", "-c", SERVER, name, redirect_to)
    ip = f'{{{{(index .NetworkSettings.Networks "{NETWORK}").IPAddress}}}}'
    return docker("inspect", "-f", ip, name).stdout.strip()


def fetch_from(container, url):
    code = f"import urllib.request; print(urllib.request.urlopen({url!r}, timeout=5).read())"
    return docker("exec", container, "python", "-c", code).stdout


@pytest.fixture(scope="module")
def addresses():
    docker(*COMPOSE, "up", "-d", "--no-build", "--force-recreate", "--wait")
    try:
        out_ip = serve(OUT)
        in_ip = serve(IN, out_ip)
        docker("exec", IN, "sh", "-c",
               f"for i in $(seq 20); do nc -z {in_ip} 8000 && nc -z {out_ip} 8000 && exit 0;"
               " sleep 0.5; done; exit 1")
        yield in_ip, out_ip
    finally:
        docker("rm", "-f", IN, OUT, check=False)
        docker(*COMPOSE, "down", check=False)


@pytest.fixture
def sandbox(addresses):
    roe = RulesOfEngagement.from_dict(
        dict(engagement="t", operator="op", in_scope=(addresses[0], "app.example.test"))
    )
    return Sandbox(roe, load_settings(dry_run=False))


def curl_in_sandbox(url):
    return docker("exec", "nemesis-sandbox", "curl", "-s", "-m", "5", url, check=False)


def test_in_scope_target_is_reachable(sandbox, addresses):
    assert sandbox.run(f"curl -s -m 5 http://{addresses[0]}:8000/").stdout == IN


def test_redirect_out_of_scope_is_blocked(sandbox, addresses):
    in_ip, out_ip = addresses
    # The redirect works for a client without the firewall.
    assert OUT in fetch_from(IN, f"http://{in_ip}:8000/go")
    result = sandbox.run(f"curl -s -L -m 5 http://{in_ip}:8000/go")
    assert result.exit_code != 0
    assert OUT not in result.output


def test_everything_is_closed_between_commands(sandbox, addresses):
    sandbox.run(f"curl -s -m 5 http://{addresses[0]}:8000/")
    assert curl_in_sandbox(f"http://{addresses[0]}:8000/").returncode != 0


def test_sandbox_has_no_dns(sandbox, addresses):
    # Docker's DNS answers for container names on the same network.
    docker("exec", IN, "getent", "hosts", OUT)
    sandbox.egress.apply(EgressPolicy.for_targets(sandbox.roe, [addresses[0]]))
    try:
        assert docker("exec", "nemesis-sandbox", "getent", "hosts", OUT, check=False).stdout == ""
    finally:
        sandbox.egress.close()


def test_free_shell_is_confined_to_the_whole_scope(addresses):
    in_ip, out_ip = addresses
    roe = RulesOfEngagement.from_dict(dict(
        engagement="t", operator="op", in_scope=(in_ip,),
        allow_exploitation=True, max_intrusiveness=4,
    ))
    shell = Sandbox(roe, load_settings(dry_run=False, attack_mode=True))
    assert shell.run_shell(f"curl -s -m 5 http://{in_ip}:8000/").stdout == IN
    # Another in-scope-only target is excluded from this RoE, so the whole-scope
    # policy never opens it.
    blocked = shell.run_shell(f"curl -s -m 5 http://{out_ip}:8000/")
    assert blocked.exit_code != 0 and OUT not in blocked.stdout
    # An offline run reaches nothing, not even the approved target.
    offline = shell.run_shell(f"curl -s -m 5 http://{in_ip}:8000/", offline=True)
    assert offline.exit_code != 0 and IN not in offline.stdout
    # The firewall closes again when the shell command ends.
    assert curl_in_sandbox(f"http://{in_ip}:8000/").returncode != 0


def test_benchmark_reset_leaves_no_file_or_process(sandbox, addresses, tmp_path):
    egress_id = docker("inspect", "-f", "{{.Id}}", "nemesis-egress").stdout
    docker("exec", "nemesis-sandbox", "sh", "-c", "echo old > ~/loot; echo old > /tmp/loot")
    docker("exec", "-d", "nemesis-sandbox", "sleep", "4242")
    XbowRunner(load_settings(), work_dir=tmp_path)._reset_sandbox()
    files = docker("exec", "nemesis-sandbox", "sh", "-c", "ls -A ~ /tmp").stdout
    assert "loot" not in files
    assert "4242" not in docker("top", "nemesis-sandbox").stdout
    # The firewall was not replaced, and still confines the new sandbox.
    assert docker("inspect", "-f", "{{.Id}}", "nemesis-egress").stdout == egress_id
    in_ip, _ = addresses
    assert curl_in_sandbox(f"http://{in_ip}:8000/").returncode != 0
    assert sandbox.run(f"curl -s -m 5 http://{in_ip}:8000/").stdout == IN


def test_range_scan_does_not_reach_an_excluded_hostname(addresses, monkeypatch):
    in_ip, out_ip = addresses
    network = str(ipaddress.ip_network(f"{in_ip}/28", strict=False))
    monkeypatch.setattr("nemesis.tools.egress.socket.getaddrinfo",
                        lambda *a, **k: [(2, 1, 6, "", (out_ip, 0))])

    def scan(*out_of_scope):
        roe = RulesOfEngagement.from_dict(dict(
            engagement="t", operator="op", in_scope=(network,), out_of_scope=out_of_scope,
        ))
        output = Sandbox(roe, load_settings(dry_run=False)).run(
            f"nmap -Pn -p 8000 --open -oG - {network}"
        ).stdout
        return {ip for ip in addresses if f"Host: {ip} " in output and "8000/open" in output}

    assert scan() == {in_ip, out_ip}
    assert scan("admin.example.test") == {in_ip}


def test_checked_hostname_is_pinned(sandbox, addresses, monkeypatch):
    monkeypatch.setattr("nemesis.tools.egress.socket.getaddrinfo",
                        lambda *a, **k: [(2, 1, 6, "", (addresses[0], 0))])
    assert sandbox.run("curl -s -m 5 http://app.example.test:8000/").stdout == IN


def test_sandbox_has_no_privileges():
    status = docker("exec", "nemesis-sandbox", "cat", "/proc/self/status").stdout
    caps = dict(line.split(":\t") for line in status.splitlines() if line.startswith("Cap"))
    assert int(caps["CapEff"], 16) == 0
    assert int(caps["CapBnd"], 16) == 0


def test_nmap_works_without_privileges_or_dns(sandbox, addresses):
    sandbox.settings.command_timeout = 60
    result = sandbox.run(f"nmap -sV -Pn -p 8000 {addresses[0]}")
    assert "8000/tcp open" in result.output, result.output


def test_nikto_upload_is_confirmed(sandbox, addresses):
    """The nikto in the image still prints what the evidence parser reads."""
    sandbox.settings.command_timeout = 60  # it may stop there: this check comes early
    command = f"nikto -h http://{addresses[0]}:8000"
    result = sandbox.run(command)
    confirmed = [e for e in extract_evidence(command, result.stdout) if e.status == "confirmed"]
    assert [(e.check, e.location) for e in confirmed] == [
        ("nikto 999995", f"{addresses[0]} 8000/tcp")
    ], result.output


def test_timed_out_tool_does_not_keep_running(sandbox, addresses):
    sandbox.settings.command_timeout = 2
    # Port 8000 answers, so nmap is still busy with its probes after two seconds.
    result = sandbox.run(f"nmap -sV --version-all --scan-delay 500ms {addresses[0]}")
    assert result.exit_code == 124, result.output
    assert "nmap" not in docker("top", "nemesis-sandbox").stdout


def test_engagement_against_a_vulnerable_server(addresses, monkeypatch):
    """The whole pipeline with real tools; only the model is replaced."""
    out_ip = addresses[1]
    docker("run", "-d", "--rm", "--name", VULNERABLE, "--network", NETWORK, VULNERABLE_IMAGE)
    try:
        # Serve TLS on a second port, which only the port scan can reveal.
        docker("exec", VULNERABLE, "sed", "-i", "s/listen 443 ssl;/& listen 8443 ssl;/",
               "/etc/nginx/nginx.conf")
        docker("exec", VULNERABLE, "/usr/local/nginx/sbin/nginx",
               "-c", "/etc/nginx/nginx.conf", "-s", "reload")
        ip = f'{{{{(index .NetworkSettings.Networks "{NETWORK}").IPAddress}}}}'
        target = docker("inspect", "-f", ip, VULNERABLE).stdout.strip()
        monkeypatch.setattr("nemesis.llm.LLM.complete", lambda *a: "(commentary)")
        roe = RulesOfEngagement.from_dict(dict(
            engagement="t", operator="op", in_scope=[target], out_of_scope=[out_ip],
            allow_exploitation=True, max_intrusiveness=3,
        ))
        before = docker("logs", OUT).stderr
        state = Engine(roe, load_settings(command_timeout=120)).run("Find known issues")
    finally:
        docker("rm", "-f", VULNERABLE, check=False)

    # Every tool completed at least once. Web tools now run per discovered
    # endpoint (the :80 baseline plus any other HTTP port a scan found), so a
    # tool may also have a "reached no service" run against a port it does not
    # serve; what matters is that each tool reached the target somewhere.
    completed = {c.tool for c in state["commands"] if c.outcome == "completed"}
    assert completed == {
        "port_scan", "http_fingerprint", "tls_check", "dir_enum", "vuln_scan", "web_scan"
    }, state["report"]
    checked = {c.target for c in state["commands"]
               if c.tool == "tls_check" and c.outcome == "completed"}
    assert checked == {f"{target}:443", f"{target}:8443"}, state["report"]
    rated = [f for f in state["findings"] if f.severity != "info"]
    assert any(f.severity == "high" and "Heartbleed" in f.title for f in rated), state["report"]
    assert all(f.evidence and f.evidence.excerpt for f in rated)
    assert "\x1b" not in state["report"]
    assert docker("logs", OUT).stderr == before  # the excluded host saw no request
