import pytest

from nemesis.mcp_server import (
    MCPConfigError,
    NemesisContext,
    op_list_tools,
    op_run,
    op_scope_check,
    op_show_roe,
)

ROE_YAML = """\
engagement: MCP test
operator: op@example.com
in_scope:
  - scanme.example.com
out_of_scope:
  - secret.scanme.example.com
allow_exploitation: false
max_intrusiveness: 1
"""


@pytest.fixture
def ctx(tmp_path, monkeypatch):
    monkeypatch.delenv("NEMESIS_ROE", raising=False)
    p = tmp_path / "roe.yaml"
    p.write_text(ROE_YAML)
    return NemesisContext.load(roe_path=str(p))


# --- the server refuses to operate without an approved scope -------------

def test_load_requires_roe(monkeypatch):
    monkeypatch.delenv("NEMESIS_ROE", raising=False)
    with pytest.raises(MCPConfigError):
        NemesisContext.load()


def test_load_bad_roe_path(monkeypatch):
    monkeypatch.delenv("NEMESIS_ROE", raising=False)
    with pytest.raises(MCPConfigError):
        NemesisContext.load(roe_path="/no/such/roe.yaml")


def test_load_reads_env(tmp_path, monkeypatch):
    p = tmp_path / "roe.yaml"
    p.write_text(ROE_YAML)
    monkeypatch.setenv("NEMESIS_ROE", str(p))
    ctx = NemesisContext.load()
    assert ctx.roe.engagement == "MCP test"


# --- read-only tools -----------------------------------------------------

def test_show_roe(ctx):
    assert "MCP test" in op_show_roe(ctx)


def test_scope_check(ctx):
    assert op_scope_check(ctx, "scanme.example.com")["in_scope"] is True
    assert op_scope_check(ctx, "evil.test")["in_scope"] is False
    assert op_scope_check(ctx, "secret.scanme.example.com")["in_scope"] is False


def test_list_tools_filtered_by_roe(ctx):
    tools = op_list_tools(ctx)
    assert tools, "expected at least one permitted tool"
    # max_intrusiveness=1, allow_exploitation=false -> only intensity-1, no exploit
    assert all(t["intensity"] <= 1 for t in tools)
    assert all(not t["requires_exploitation"] for t in tools)


# --- run is gated and dry-run by default ---------------------------------

def test_run_defaults_to_dry_run(ctx):
    result = op_run(ctx, "map the web tier")
    assert result["dry_run"] is True
    assert result["commands_executed"] == 0  # nothing ran
    assert "Nemesis Engagement Report" in result["report"]


def test_client_cannot_turn_off_the_operators_dry_run(tmp_path, monkeypatch):
    monkeypatch.setenv("NEMESIS_DRY_RUN", "true")
    path = tmp_path / "roe.yaml"
    path.write_text(ROE_YAML)
    result = op_run(NemesisContext.load(roe_path=str(path)), "obj", dry_run=False)
    assert result["dry_run"] is True
    assert result["commands_executed"] == 0


def test_run_explicit_dry_run_flag(ctx):
    result = op_run(ctx, "obj", dry_run=True)
    assert result["dry_run"] is True
    assert result["commands_total"] >= 1
    assert result["commands_executed"] == 0
