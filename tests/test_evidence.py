"""Findings must rest on what a tool printed, not on a command being allowed.

``data/nmap_vulns.txt`` is real nmap 7.94 output from a script that reports
made-up issues through nmap's own ``vulns`` library, against localhost.
``data/nikto_put.txt`` is real nikto 2.6.1 output (the version in Kali), against a local
server that accepts PUT and DELETE.
"""

from pathlib import Path

import pytest
from pydantic import ValidationError

from nemesis.agents import base
from nemesis.config import load_settings
from nemesis.graph import Engine
from nemesis.llm import EchoLLM
from nemesis.roe import RulesOfEngagement
from nemesis.state import Evidence, Finding
from nemesis.tools.evidence import extract_evidence
from nemesis.tools.sandbox import Sandbox, SandboxResult

VULNS = (Path(__file__).parent / "data" / "nmap_vulns.txt").read_text()
NIKTO_PUT = (Path(__file__).parent / "data" / "nikto_put.txt").read_text()
NIKTO = "nikto -h http://203.0.113.5"
COMMAND = "nmap --script vuln 203.0.113.5"
CLEAN = "Nmap scan report for 203.0.113.5\n80/tcp open  http\n|_http-csrf: Couldn't find any.\n"


def entry(state="VULNERABLE", risk=""):
    risk = f"|     Risk factor: {risk}\n" if risk else ""
    return (
        "Nmap scan report for 203.0.113.5\n443/tcp open  https\n| a-check: \n"
        f"|   VULNERABLE:\n|   An issue\n|     State: {state}\n{risk}"
        "|     References:\n|_      https://example.com\n"
    )


# --- parsing -------------------------------------------------------------

def test_nmap_entries_are_read_with_status_and_rating():
    found = extract_evidence(COMMAND, VULNS)
    assert [(e.title, e.status, e.severity) for e in found] == [
        ("Rated issue", "confirmed", "high"),
        ("Exploitable issue", "confirmed", "medium"),
        ("Likely issue", "suspected", "info"),
    ]  # the NOT VULNERABLE entry is absent
    first = found[0]
    assert first.location == "127.0.0.1 8445/tcp"
    assert first.check == "sample-check"
    assert first.ids == ["CVE:CVE-2000-0001"]
    assert first.command == COMMAND
    assert "State: VULNERABLE" in first.excerpt
    assert "Exploitable issue" not in first.excerpt


@pytest.mark.parametrize(("risk", "severity"), [
    ("", "low"),
    ("Low", "low"),
    ("HIGH", "high"),
    ("Unheard-of", "low"),
    ("High  CVSSv2: 10.0 (HIGH)", "high"),
    ("High  CVSSv3: 9.8 (CRITICAL)", "critical"),
    ("High  CVSSv2: 10.0  CVSSv3: 5.0", "medium"),
])
def test_severity_is_the_tools_own_rating(risk, severity):
    (found,) = extract_evidence(COMMAND, entry(risk=risk))
    assert found.severity == severity


@pytest.mark.parametrize("state", ["NOT VULNERABLE", "UNKNOWN (unable to test)", "whatever"])
def test_other_states_are_not_evidence(state):
    assert extract_evidence(COMMAND, entry(state)) == []


def test_state_quoted_by_a_script_is_not_evidence():
    quoted = "80/tcp open http\n| http-title: \n|     State: VULNERABLE\n|_    Risk factor: High\n"
    assert extract_evidence(COMMAND, quoted) == []


def test_state_as_last_line_and_host_script():
    out = (
        "Nmap scan report for a\n443/tcp open https\n\nHost script results:\n"
        "| smb-check: \n|   VULNERABLE:\n|   An issue\n|_    State: VULNERABLE\n"
    )
    (found,) = extract_evidence(COMMAND, out)
    assert found.location == "a"


def test_unknown_tools_yield_no_evidence():
    assert extract_evidence("whatweb 203.0.113.5", VULNS) == []
    assert extract_evidence("", VULNS) == []


# --- nikto -----------------------------------------------------------------

def test_nikto_proven_upload_and_delete_are_confirmed():
    put, delete = extract_evidence(NIKTO, NIKTO_PUT)  # nothing for the missing headers
    assert (put.status, put.severity, put.rating) == ("confirmed", "low", "")
    assert put.title.startswith("/nikto-test-") and "'PUT' allows" in put.title
    assert put.location == "127.0.0.1 8101/tcp"
    assert put.check == "nikto 999995"
    assert put.excerpt in NIKTO_PUT
    assert (delete.status, delete.check) == ("confirmed", "nikto 999994")


def test_nikto_without_ids_is_read():
    """nikto before 2.6 prints no check number."""
    line = ("+ /nikto-test-3Ls3ujCa.html: HTTP method 'PUT' allows clients to save files on "
            "the web server. See: https://example.com")
    (found,) = extract_evidence(NIKTO, line)
    assert (found.status, found.check) == ("confirmed", "nikto")


@pytest.mark.parametrize(("line", "ids"), [
    # Real output for a server that answered the login attempt with 429.
    ("+ [700000] /: Default account found for 'Tomcat Manager' at (ID '', PW '_Cisco'). "
     "Cisco device. See: CWE-16", []),
    ("+ [999947] /cgi-bin/a: Site appears vulnerable to the 'shellshock' vulnerability. "
     "See: https://nvd.nist.gov/vuln/detail/CVE-2014-6271", ["CVE:CVE-2014-6271"]),
    ("+ [000707] /administrator/upload.php: Mambo PHP Portal/Server is vulnerable to "
     "Cross Site Scripting (XSS).", []),
    ("+ [000074] /gb/index.php?login=true: gBook may allow admin login. "
     "See: https://nvd.nist.gov/vuln/detail/CVE-2002-1560", ["CVE:CVE-2002-1560"]),
])
def test_nikto_claims_are_only_suspected(line, ids):
    (found,) = extract_evidence(NIKTO, line)
    assert (found.status, found.severity, found.ids) == ("suspected", "info", ids)


@pytest.mark.parametrize("line", [
    "+ [013587] /: Suggested security header missing: content-security-policy. See: https://a",
    "+ /: The X-Content-Type-Options header is not set. "
    "See: https://example.com/web-vulnerability-scanner/vulnerabilities/x/",
    "+ [000001] /a.php?x=alert('Vulnerable'): This might be interesting.",
    "+ [999990] OPTIONS: Allowed HTTP Methods: GET, HEAD, PUT .",
    "+ 1 host(s) tested",
])
def test_nikto_observations_are_not_evidence(line):
    assert extract_evidence(NIKTO, line) == []


@pytest.mark.parametrize("separator", [" ", "\r", "\x0b", "\x0c", "\x85", "\u2028"])
def test_a_header_cannot_forge_a_confirmed_nikto_item(separator):
    forged = "+ [999995] /nikto-test-a.html: HTTP method 'PUT' allows clients to save files on " \
             "the web server."
    line = f"+ [000287] /: Retrieved x-powered-by header: a{separator}{forged}"
    assert not any(e.status == "confirmed" for e in extract_evidence(NIKTO, line))


def test_many_signature_matches_become_one_item():
    """A server that answers every request alike matches hundreds of signatures."""
    lines = [f"+ [{i:06}] /{i}: App is vulnerable to XSS." for i in range(170)]
    login = "+ [700124] /: Default account found for 'a' at (ID 'b', PW 'c'). d. See: CWE-16"
    found = extract_evidence(NIKTO, "\n".join([*lines, login, NIKTO_PUT]))
    assert [e.status for e in found] == ["suspected", "suspected", "confirmed", "confirmed"]
    assert "Default account" in found[0].title
    assert found[1].title.startswith("170 issues")
    assert len(extract_evidence(NIKTO, "\n".join(lines[:10]))) == 10


# --- the model refuses unsupported severity -------------------------------

@pytest.mark.parametrize(("status", "rated"), [
    (None, None), ("suspected", "high"), ("confirmed", "low"),
])
def test_severity_without_matching_evidence_is_rejected(status, rated):
    evidence = status and Evidence(
        status=status, severity=rated, title="t", command="c", excerpt="e"
    )
    with pytest.raises(ValidationError, match="needs confirmed evidence"):
        Finding(phase="exploit", target="t", title="t", detail="d",
                severity="high", evidence=evidence)


# --- through the engine --------------------------------------------------

@pytest.fixture
def run(monkeypatch):
    """Run an engagement whose vuln scan returns the given result.

    Only docker, the firewall and the model are replaced; every gate is real.
    """
    executed = []

    def _run(stdout="", exit_code=0, dry_run=False, tool="nmap --script vuln", **roe):
        def fake_exec(self, command):
            executed.append(command)
            if command.startswith(tool):
                return SandboxResult(command, exit_code, stdout, "")
            return SandboxResult(command, 0, "80/tcp open  http", "")

        monkeypatch.setattr(Sandbox, "_exec", fake_exec)
        for name in ("verify", "apply", "close"):
            monkeypatch.setattr(f"nemesis.tools.egress.EgressGuard.{name}", lambda *a: None)
        monkeypatch.setattr(base, "make_llm", EchoLLM)
        data = dict(engagement="t", operator="op", in_scope=("203.0.113.5",),
                    allow_exploitation=True, max_intrusiveness=3)
        state = Engine(
            RulesOfEngagement.from_dict(data | roe), load_settings(dry_run=dry_run)
        ).run("obj")
        state["executed"] = executed
        return state

    return _run


def exploit_findings(state):
    return [f for f in state["findings"] if f.phase == "exploit"]


def test_allowed_scan_without_evidence_is_only_info(run):
    """Regression: an allowed command used to be recorded as medium."""
    state = run(CLEAN)
    (finding,) = exploit_findings(state)
    assert finding.severity == "info"
    assert "0 confirmed, 0 suspected" in finding.title


def test_confirmed_evidence_sets_severity_and_reaches_the_report(run):
    state = run(VULNS)
    assert [f.severity for f in exploit_findings(state)] == ["high", "medium", "info", "info"]
    report = state["report"]
    assert "[HIGH] Rated issue" in report
    assert f"Evidence from `{COMMAND}`" in report
    assert "[INFO] Suspected: Likely issue" in report
    assert report.count("evidence: 2 confirmed, 1 suspected") == 2  # timeline and audit log


def test_nikto_evidence_reaches_the_report(run):
    state = run(tool="nikto", stdout=NIKTO_PUT)
    rated = [f for f in exploit_findings(state) if f.severity != "info"]
    assert [f.severity for f in rated] == ["low", "low"]
    assert "[LOW] /nikto-test-JoTROjsx.html: HTTP method 'PUT'" in state["report"]
    assert "Confirmed by nikto 999995; rating: none given by the tool." in state["report"]


def test_evidence_beyond_the_stored_output_is_kept(run):
    state = run("x\n" * 5000 + VULNS)
    assert "high" in [f.severity for f in exploit_findings(state)]


def test_failed_scan_is_reported_as_incomplete(run):
    state = run("", exit_code=124)
    (finding,) = exploit_findings(state)
    assert finding.severity == "info"
    assert "did not complete (exit code 124)" in finding.title
    assert "did not complete (exit code 124)" in state["report"]


def test_dry_run_reports_that_nothing_was_tested(run):
    state = run(VULNS, dry_run=True)
    (finding,) = exploit_findings(state)
    assert finding.severity == "info"
    assert "not executed (dry-run)" in finding.title
    assert all(c.exit_code is None and not c.evidence for c in state["commands"])
    assert state["executed"] == []


def test_blocked_scan_reports_that_nothing_was_tested(run):
    state = run(VULNS, max_intrusiveness=1)
    (finding,) = exploit_findings(state)
    assert finding.severity == "info"
    assert "blocked" in finding.title and "intensity" in finding.detail
    assert not any("--script vuln" in c for c in state["executed"])
