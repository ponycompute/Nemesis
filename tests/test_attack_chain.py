from pathlib import Path

from nemesis.attack_chain import build_attack_chain
from nemesis.export import EngagementRecord, render_html
from nemesis.roe import RulesOfEngagement
from nemesis.state import CommandRecord, Evidence, Finding, Service
from nemesis.tools.evidence import extract_evidence

DATA = Path(__file__).parent / "data"
ROE = RulesOfEngagement(engagement="Lab", operator="op", in_scope=("a.test",))


def command(**kw):
    base = dict(agent="recon", target="a.test", command="nmap a.test", allowed=True,
                executed=True, tool="port_scan", intensity=1, exit_code=0)
    return CommandRecord(**{**base, **kw})


def evidence(status="confirmed", severity="high", title="Bug", location="10.0.0.5 443/tcp", **kw):
    return Evidence(status=status, severity=severity if status == "confirmed" else "info",
                    title=title, location=location, command="c", excerpt="e", **kw)


def html(commands, **kw):
    return render_html(EngagementRecord(objective="o", dry_run=False, planner="sequential",
                                        roe=ROE, findings=[], commands=commands, **kw))


def test_results_of_several_tools_join_on_the_scanned_name():
    [host] = build_attack_chain([
        command(hosts=["10.0.0.5"], services=[Service(host="10.0.0.5", port=3000)]),
        command(target="http://a.test:3000", tool="web_scan",
                evidence=[evidence(location="10.0.0.5 3000/tcp")]),
    ])
    assert (host.name, host.found_by) == ("a.test", "port_scan")
    [service] = host.services.values()
    assert (service.port, service.protocol, service.found_by) == ("3000/tcp", "HTTP", "port_scan")
    assert [(i.tool, i.confirmed) for i in service.issues] == [("web_scan", True)]


def test_a_range_uses_addresses_and_never_reverse_dns_names():
    hosts = build_attack_chain([command(
        target="10.0.0.0/25,10.0.0.128/26", hosts=["10.0.0.10", "10.0.0.9"],
        evidence=[evidence(location="bank.example (10.0.0.9) 21/tcp"),
                  evidence(location="10.0.0.10", title="Host-wide")],
    )])
    assert [h.name for h in hosts] == ["10.0.0.9", "10.0.0.10"]
    assert [list(h.services) for h in hosts] == [["21/tcp"], [""]]


def test_ipv6_locations():
    [host] = build_attack_chain([
        command(target="fd00::/64", evidence=[evidence(location="fd00::5 443/tcp")])])
    assert (host.name, list(host.services)) == ("fd00::5", ["443/tcp"])


def test_worst_confirmed_issue_first_and_repeats_dropped():
    low, high = evidence(severity="low", title="L"), evidence(severity="high", title="H")
    maybe = evidence(status="suspected", title="S")
    hosts = build_attack_chain([
        command(target="a.test", evidence=[maybe]),
        command(target="b.test", evidence=[maybe, low, high]),
        command(target="b.test", evidence=[high]),
        command(target="0.test", hosts=["10.0.0.1"]),
    ])
    assert [h.name for h in hosts] == ["b.test", "a.test", "0.test"]
    assert [i.evidence.title for i in hosts[0].services["443/tcp"].issues] == ["H", "L", "S"]


def test_commands_that_did_not_run_add_nothing():
    skipped = dict(executed=False, exit_code=None, hosts=["10.0.0.5"], evidence=[evidence()])
    commands = [command(**skipped), command(allowed=False, **skipped)]
    assert build_attack_chain(commands) == []
    assert "No live host, service or issue was observed" in html(commands)


def test_real_nmap_output_keeps_confirmed_and_suspected_apart():
    cmd = "nmap --script vuln a.test"
    found = extract_evidence(cmd, (DATA / "nmap_vulns.txt").read_text())
    page = html([command(command=cmd, tool="vuln_scan", evidence=found)])
    chain = page[page.index("<h2>Attack chain"):page.index("<h2>Confirmed findings")]
    assert chain.count('class="issue confirmed"') == sum(e.status == "confirmed" for e in found)
    assert chain.count('class="issue suspected"') == sum(e.status == "suspected" for e in found)
    likely = chain[chain.index("Likely issue"):]
    assert "Suspected by vuln_scan" in likely[:200]
    assert "8445/tcp" in chain


def test_model_text_stays_out_and_target_text_is_escaped():
    bad = "<script>alert(1)</script>"
    page = html(
        [command(tool=bad, evidence=[evidence(title=bad, check=bad, ids=[bad], location=bad)]),
         command(target="10.0.0.0/24", evidence=[evidence(location=bad)])],
        summary="model says pwned",
    )
    chain = page[page.index("<h2>Attack chain"):page.index("<h2>Confirmed findings")]
    assert "<script" not in page
    assert "&lt;script&gt;" in chain
    assert "pwned" not in chain


def test_notes_do_not_become_nodes():
    record = EngagementRecord(
        objective="o", dry_run=False, planner="sequential", roe=ROE, commands=[command()],
        findings=[Finding(phase="recon", target="z.test", title="Model claim", detail="d")])
    assert build_attack_chain(record.timeline()) == []
