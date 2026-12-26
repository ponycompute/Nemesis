import pytest
import yaml

from nemesis.config import Profile, load_settings
from nemesis.graph import Engine
from nemesis.roe import RulesOfEngagement
from nemesis.tools.catalog import CatalogError, load_catalog, load_default_catalog
from nemesis.tools.registry import Tool, ToolRegistry


def make_roe(**kw):
    base = dict(engagement="t", operator="op", in_scope=("scanme.example.com",))
    base.update(kw)
    return RulesOfEngagement.from_dict(base)


# --- bundled catalog -----------------------------------------------------

def test_default_catalog_loads_with_intensities():
    reg = load_default_catalog()
    port = reg.get("port_scan")
    assert port is not None and port.intensity == 1
    vuln = reg.get("vuln_scan")
    assert vuln.requires_exploitation and vuln.intensity == 3


def test_tool_intensity_out_of_range_rejected():
    with pytest.raises(ValueError):
        Tool("x", "recon", "s", "cmd {target}", intensity=9)


# --- RoE-aware filtering -------------------------------------------------

def test_available_filters_by_intensity():
    reg = load_default_catalog()
    # max_intrusiveness=1 -> only intensity-1 tools, no exploitation tools
    light = reg.available(max_intensity=1, allow_exploitation=False)
    assert light and all(t.intensity == 1 for t in light)
    assert all(not t.requires_exploitation for t in light)


def test_available_double_lock_on_exploitation():
    reg = load_default_catalog()
    # Even at high intensity, exploitation tools need allow_exploitation.
    no_exploit = reg.available(max_intensity=5, allow_exploitation=False)
    assert all(not t.requires_exploitation for t in no_exploit)
    with_exploit = reg.available(max_intensity=5, allow_exploitation=True)
    assert any(t.requires_exploitation for t in with_exploit)


def test_permits_reasons():
    reg = ToolRegistry()
    hot = Tool("hot", "exploit", "s", "cmd {target}", intensity=4, requires_exploitation=True)
    ok, why = reg.permits(hot, max_intensity=1, allow_exploitation=True)
    assert not ok and "intensity" in why
    ok, why = reg.permits(hot, max_intensity=5, allow_exploitation=False)
    assert not ok and "exploitation" in why
    ok, _ = reg.permits(hot, max_intensity=5, allow_exploitation=True)
    assert ok


# --- catalog file errors -------------------------------------------------

def test_load_catalog_missing_file():
    with pytest.raises(CatalogError):
        load_catalog("/no/such/catalog.yaml")


def test_load_catalog_rejects_bad_schema(tmp_path):
    p = tmp_path / "bad.yaml"
    p.write_text("tools:\n  - name: x\n")  # missing phase/summary/template
    with pytest.raises(CatalogError):
        load_catalog(p)


def test_load_catalog_rejects_duplicate(tmp_path):
    p = tmp_path / "dup.yaml"
    p.write_text(
        "tools:\n"
        "  - {name: a, phase: recon, summary: s, template: 'c {target}'}\n"
        "  - {name: a, phase: recon, summary: s, template: 'c {target}'}\n"
    )
    with pytest.raises(CatalogError):
        load_catalog(p)


def test_custom_catalog_via_settings(tmp_path):
    p = tmp_path / "cat.yaml"
    p.write_text("tools:\n  - {name: solo, phase: recon, summary: s, template: 'nmap {target}'}\n")
    reg = load_catalog(p)
    assert [t.name for t in reg.all()] == ["solo"]


# --- intensity gate recorded in the audit log ---------------------------

def test_intensity_gate_blocks_and_records_tool():
    # exploitation authorized but intrusiveness capped at 1 -> vuln_scan (i3) blocked
    settings = load_settings(profile=Profile.TEST, dry_run=True)
    roe = make_roe(allow_exploitation=True, max_intrusiveness=1)
    state = Engine(roe, settings).run("obj")
    blocked = [c for c in state["commands"] if c.tool == "vuln_scan" and not c.allowed]
    assert blocked, "vuln_scan should be blocked by the intensity cap"
    assert blocked[0].intensity == 3
    assert "intensity" in blocked[0].reason


def test_audit_records_tool_name_for_recon():
    settings = load_settings(profile=Profile.TEST, dry_run=True)
    state = Engine(make_roe(), settings).run("obj")
    recon_cmds = [c for c in state["commands"] if c.tool == "port_scan"]
    assert recon_cmds and recon_cmds[0].intensity == 1
    assert "Attack timeline" in state["report"]


# --- catalog safety checks -----------------------------------------------

@pytest.mark.parametrize("fields, message", [
    ({"phase": "reconn"}, "unknown phase"),
    ({"template": "nmap"}, "template"),
    ({"template": "nmap {target} {extra}"}, "template"),
    ({"template": "nmap {target"}, "template"),
    ({"phase": "exploit"}, "requires_exploitation"),
    ({"phase": "post_exploit"}, "requires_exploitation"),
    ({"intensity": 3}, "requires_exploitation"),
    ({"requires_exploitation": "false"}, "requires_exploitation"),
    ({"intensity": "1"}, "intensity"),
    ({"intensity": True}, "intensity"),
    ({"targets": "hosts"}, "targets"),
    ({"tls": "false"}, "tls"),
    ({"tls": True, "targets": "range"}, "tls"),
    ({"tls": True, "web": True}, "tls"),
    ({"template": "ffuf -u http://{target}/FUZZ -w {opts}"}, "opts"),
    ({"opts": "-p 80"}, "opts"),
])
def test_load_catalog_rejects_unsafe_entry(tmp_path, fields, message):
    entry = {"name": "x", "phase": "recon", "summary": "s", "template": "nmap {target}"}
    p = tmp_path / "cat.yaml"
    p.write_text(yaml.safe_dump({"tools": [entry | fields]}))
    with pytest.raises(CatalogError, match=message):
        load_catalog(p)


def test_catalog_without_the_default_tools_does_not_crash():
    reg = ToolRegistry()
    reg.register(Tool("solo", "recon", "s", "nmap {target}"))
    settings = load_settings(profile=Profile.TEST, dry_run=True)
    roe = make_roe(allow_exploitation=True, max_intrusiveness=5)
    state = Engine(roe, settings, reg).run("obj")
    assert [c.tool for c in state["commands"]] == ["solo"]
    assert "Vulnerability checks: none available for this scope and catalog" in {
        f.title for f in state["findings"]
    }
