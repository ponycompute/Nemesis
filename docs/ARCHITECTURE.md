# Nemesis architecture

This document describes how Nemesis is put together and, just as importantly,
where the safety controls live. The guiding constraint is that Nemesis is an
**authorized-testing** framework: the architecture enforces operator consent and
scope at every layer.

## Layers

```
 CLI (typer)  ──►  Engine / LangGraph  ──►  Agents  ──►  Sandbox (docker)
      │                                        │              │
      └────────────── RoE (scope + consent) ───┴──────────────┘
```

| Module | Responsibility |
|---|---|
| `nemesis.roe` | Loads the operator-approved Rules of Engagement; the default-deny scope gate. |
| `nemesis.config` | Settings and per-role model profiles (`eco` / `max` / `test`). |
| `nemesis.state` | The `EngagementState` threaded through the graph: findings, command audit log, context. |
| `nemesis.llm` | Provider-agnostic model calls via LiteLLM; `EchoLLM` for offline/dry-run. |
| `nemesis.tools.sandbox` | The only place that executes commands; scope-checks + audits every one. |
| `nemesis.tools.egress` | Limits the sandbox's network to the current command's in-scope addresses. |
| `nemesis.tools.registry` | The tool catalog: tools with an **intensity grade**, filtered by RoE. |
| `nemesis.tools.catalog` | Loads the toolset from YAML (bundled default or operator-supplied). |
| `nemesis.agents.*` | Orchestrator + specialists (recon, exploit, post-exploit, reporter). |
| `nemesis.graph` | `Engine` (dependency-light driver) and `build_graph` (LangGraph). |
| `nemesis.export` | Saves the engagement record (JSON) and renders it as HTML or a CSV timeline. |
| `nemesis.attack_chain` | Links hosts, services and issues from the record, for the HTML report's graph. |
| `nemesis.cli` | Operator entry point with the scope-confirmation gate. |
| `tui/` | Terminal UI (Rust) that drives the CLI. |

## The RoE gate (safety core)

`RulesOfEngagement` is the heart of the framework:

- **Default-deny.** `is_target_in_scope` returns `True` only when a target
  explicitly matches an `in_scope` entry and matches no `out_of_scope` entry.
- **Exclusions win.** `out_of_scope` is checked first.
- **Match semantics.** A CIDR target must fit entirely inside an in-scope network
  and must not overlap an excluded one. Hostnames match by glob, and a URL is
  always judged by its host.
- **Immutable.** The dataclass is frozen for the duration of an engagement.
- **Strict types.** A value of the wrong type, such as `allow_exploitation: "false"`
  in quotes or a single string where a list belongs, is refused, not converted.

Every command flows through `Sandbox.check()`, which reads the same argument list
that is executed (there is no shell). Every argument counts as a target unless it
is a plain flag or the value of an option listed in `VALUE_OPTIONS`
(`tools/sandbox.py`). Anything the gate cannot interpret is refused, and there is
no "run anyway" path. A custom tool whose options take plain values needs an
entry in that table.

The gate checks what a command names. Where its packets can go is limited
separately, by the egress policy.

## Egress policy

The sandbox joins the network namespace of a separate `egress` container, which
holds an nftables firewall that denies everything by default. The sandbox has no
capabilities, so it can neither change the rules nor send raw packets around
them. For each command, `nemesis.tools.egress`:

1. resolves the command's hostnames on the operator's side, and refuses the
   command if an address is excluded by the RoE;
2. pins those addresses in the sandbox's `/etc/hosts`, because the sandbox has no
   DNS access;
3. opens the firewall for those addresses only, and closes it when the command
   ends.

A redirect to any other address therefore fails, even to another in-scope host.
That host needs its own command. If the sandbox is not behind the firewall, or
the policy cannot be applied, the command does not run.

Things to know:

- **Internal addresses need approval by address.** A hostname that resolves to a
  private, loopback or link-local address is refused unless an `in_scope` IP or
  CIDR covers it. Otherwise whoever controls the target's DNS could point Nemesis
  at the operator's own network.
- **Scans are unprivileged.** Without raw sockets, nmap uses TCP connect scans.
  SYN, UDP and OS-detection scans do not work.
- **Filtering is by IP address.** Another site on the same address, such as
  behind a shared CDN, is not distinguished.
- **One engagement per sandbox.** The firewall holds one policy at a time.

## Agents

Each agent subclasses `agents.base.Agent` and implements `act(state) -> dict`.
The return dict is merged into `EngagementState` using list/dict reducers (same
semantics as LangGraph's annotated reducers), so findings, commands, and
messages accumulate across the run.

- **Orchestrator** — owns the objective and routes to the next specialist via a
  pluggable **planner** (see below), under a hard step cap that bounds every run.
- **Recon** — runs the catalog's recon tools on concrete in-scope hosts/CIDRs;
  never needs exploitation authorization. Live hosts it finds in an approved range
  are put in `context` for later checks, and so are the HTTP and TLS services a port
  scan reports: web tools (`web: true`) run against each discovered endpoint as a
  URL, so a web app on any port — not only `:80` — is tested (see "Web endpoints"),
  and TLS tools (`tls: true`) against each TLS service (see "TLS services").
- **Exploit** — runs the catalog's exploit-phase checks; inert unless `allow_exploitation` is true; otherwise it only
  reports candidate issues for operator review.
- **Post-exploit** — reasons about demonstrated impact; does not pivot or persist
  autonomously.
- **Reporter** — renders findings + the full command audit log into `report.md`.

## Planning

A `planner.Planner` (`config.planner` / `--planner`) decides two things: which
phase runs next, and which check runs next within a phase.

- **`sequential`** (default) — deterministic pipeline: recon → exploit →
  post-exploit → report, running every permitted check, least intrusive first.
  Predictable and fully auditable.
- **`model`** — an LLM chooses the next phase from the phases not yet completed,
  and may finish early (e.g. go straight to reporting when nothing is
  exploitable, or when exploitation is not authorized). It judges by the output of
  the checks run so far, because recon findings are never rated. Within a phase it sees the
  results so far, picks the next check, and may end the phase. This is the
  autonomous decision.

Recon and exploit share the per-tool loop in `agents/tool_loop.py`. It builds the
list of possible checks: each permitted catalog tool, applied to each in-scope
target the tool accepts (its `targets` field: `any`, `host` or `range`). Hosts
that nmap finds in a range are added for `host` tools, if they are in scope.

Model planning is kept safe by construction:

- The planner only **picks from that list**. It never writes a command or a target,
  so neither the model nor tool output that tries to instruct it can add one. All
  actions still run through the specialists and the RoE-gated sandbox.
- Each phase and each check runs **at most once**, so the graph always terminates.
- Any invalid/unparseable model output **falls back** to the deterministic
  choice, so a misbehaving model can neither route out of bounds nor stall. The
  report counts these decisions and says why, so they never pass for the model's.
- The **step cap** and the **command cap** (`NEMESIS_MAX_COMMANDS`, 40 by default)
  apply regardless of planner. Checks left out are listed in the report.

## Tool catalog & intensity

Tools live in a YAML **catalog** (`tools/catalog.yaml`, or a file passed via
`--catalog` / `NEMESIS_CATALOG_PATH`), so an engagement can curate its toolset
without code changes. Each entry has a `name`, `phase`, a one-line `summary`, a
command `template`, an **intensity** (1–5), and a `requires_exploitation` flag.
Optional fields are `targets` (what the tool can be pointed at), `opts` (fixed
text for an `{opts}` placeholder), `web` (an HTTP tool; see "Web endpoints") and
`tls` (a TLS tool; see "TLS services").

Intensity is a second, independent limit alongside scope. A tool runs only when
**both** hold:

- its `intensity` ≤ the RoE's `max_intrusiveness`, **and**
- if `requires_exploitation`, the RoE sets `allow_exploitation`.

The loader refuses a tool outside recon, or of intensity 3 and up, that does not
set `requires_exploitation: true`, so leaving the flag out cannot open that lock.

`Agent.run_command` enforces this (gate 1) before the sandbox enforces scope
(gate 2). Neither gate replaces the other; the sandbox stays the single place
that executes, and the RoE scope check is unchanged.

Scale: `1` light recon · `2` active recon · `3` vulnerability validation ·
`4` exploitation · `5` high-impact. Inspect it with `nemesis tools [--roe …]`.

### Web endpoints

A tool marked `web: true` (e.g. `http_fingerprint`, `dir_enum`, `web_scan`)
targets one web service, so its `{target}` is a **URL** — scheme, host and port.
Each host's endpoints are the port-80 baseline (`http://host`) plus every HTTP(S)
service a port scan reported on it: a `3000/tcp open http` line becomes
`http://host:3000`, an `ssl/http` service becomes `https://host:8443`. The web
tools then run once per endpoint, so an app on a non-standard port is tested
instead of missed. Discovery stays conservative — only addresses from scan
output are used, never reverse-DNS names, and only the `http`-labelled ports —
and every resulting command still passes the unchanged scope and egress gates.
`tool_loop.endpoint_url` builds the URLs and drops default ports so the baseline
and a discovered `:80` are not tested twice.

### TLS services

A tool marked `tls: true` (e.g. `tls_check`) targets one TLS service, so its
`{target}` is `host:port`. It runs on port 443 of each host, plus every port where
nmap completed a TLS handshake (`ssl/http`, `ssl/imap`, `ssl/unknown`), so HTTPS on
`:8443` and mail or directory services are checked too. The port is always written
out, so the scope gate sees it and excluding `host:443` keeps the check away.

Two kinds of service are not found: ones on ports the port scan does not cover
(nmap's default is its 1,000 most common), and ones that switch to TLS after a
plain-text start (STARTTLS), which nmap lists under their plain name.

A custom catalog written before this option needs `tls: true` on its TLS tool;
without it, the tool still runs once per host on its own default port.

## Evidence and severity

Severity comes from what a tool printed. A command being allowed to run, or a
model's reading of its output, never raises it. `tools/evidence.py` parses the
full output of each executed command into `Evidence`:

| Tool output | Evidence | Finding severity |
|-------------|----------|------------------|
| States the target is vulnerable | `confirmed` | The tool's own rating (CVSS score first, then risk factor); `low` if it gives none |
| Calls it likely | `suspected` | `info`, titled "Suspected: …" |
| Anything else, including output no parser understands | none | No finding beyond an `info` note on how the check went |

`Finding` itself rejects any severity above `info` without confirmed evidence of
that severity. A dry-run, blocked or failed check says so in its title, so it
cannot be read as a clean result. So does a check that "reached no service": most
of these tools exit with status 0 even when every connection was refused.

The executive summary and the analysis in each phase note are the model's own
words. They are labelled and quoted as such, so they cannot pass for findings. If a model call fails, the report is still
written, with the reason in place of the text.

A summary can also be wrong about what was tested, so it is handled twice
(`nemesis.summary_check`):

1. Before writing, every agent is given the audit log and the checks that were offered
   but not run, and is told that they outrank earlier analysis.
2. Afterwards, one more model call per run lists what the summary says about which checks
   ran. That call does not see the log. Code compares each statement with the log and
   prints every contradiction above the summary, with what the log says. The summary's
   own text is never changed.

A model reads the summary because it can word a check in any way or language, but it never
decides who is right. It can miss a statement, so "Contradicted by it: 0" does not prove
the summary correct. Only which checks ran is compared, not the findings or the advice.
A statement that is partly fair, such as "not tested" for a check that failed or for a
host with one endpoint left out, is not reported. If the call fails, the report says that
nothing was compared.

Two tools are parsed today:

- **nmap**: checks that report through its `vulns` library.
- **nikto**: it gives no ratings and states most issues as fact because a page
  matched a signature, so its wording alone is never `confirmed`:

| nikto output | Evidence |
|--------------|----------|
| PUT or DELETE is allowed: nikto uploaded a file and read it back, or then removed it | `confirmed`, `low` |
| Default or blank credentials, Shellshock, Optionsbleed, MS10-070: tested, but can be wrong. For example, a rate-limit answer counts as a login | `suspected` |
| Any other item that says "vulnerable" or cites a CVE | `suspected`; more than 10 in one scan become a single item |
| Everything else, such as missing headers and cookie flags | none |

If a server allows PUT but not DELETE, nikto's small test file stays on it. The
finding names the file so that it can be removed.

Issues printed as free text, and results from other tools, are not rated: the
operator has to read them. "0 confirmed" therefore means that nothing was proven,
not that the target is safe. To support another tool, add a parser to `PARSERS`.

## Audit trail & attack timeline

Every `CommandRecord` now carries the `tool` and its `intensity`, so the audit
log answers *which tool was used, when, and how intrusive it was*. The reporter
emits an **attack timeline** (actions ordered by timestamp) in addition to the
audit log. Both show how each executed command ended and how much evidence it
produced.

`nemesis run` also saves an `EngagementRecord` (`nemesis.export`) as JSON: the RoE,
the findings, and every command with its start and end time. `nemesis export`
renders HTML and CSV from that file alone, so the same record always gives the
same report and no test is repeated. Loading a record re-checks that every rated
finding carries matching evidence. The file is not signed, so this does not prove
that nobody edited it.

Exports hold text that a target controls. HTML is escaped and has no scripts, its
content policy blocks all loading, and model text is labelled and shown without
links or images. CSV cells that a spreadsheet would read as a formula get a
leading `'`.

The HTML report draws an **attack chain** (`nemesis.attack_chain`): host, service, issue.
It is built from the structured results of executed commands, never from model text, and
keeps the evidence's `confirmed` or `suspected` status. Issues are not linked to each
other, because no tool reports that one leads to another. It needs no graph database:
one engagement is a small tree that the record already holds. A database would only
help with queries across many engagements.

## Execution model

- Commands run via `docker exec`, without a shell, into the `nemesis-sandbox` container defined in
  `docker/docker-compose.yml`, behind the per-command egress firewall.
- The container is disposable and runs as a non-root user.
- The time limit (`NEMESIS_COMMAND_TIMEOUT`) is enforced inside the container, so a
  tool that exceeds it is stopped and cannot send traffic during a later command.
  What it printed until then is kept.
- Terminal control sequences are removed from tool output before it is stored.
- `--dry-run` short-circuits execution: commands are validated, logged, and
  returned as if run, with no side effects. This is also what the test suite and
  CI use, so no credentials or network are required to exercise the full graph.

## Two orchestration backends

`graph.Engine` is a small synchronous driver that steps the orchestrator and
specialists directly — it has no hard dependency on LangGraph, so Nemesis runs
end to end even in a minimal environment. `graph.build_graph` constructs the
equivalent `langgraph.StateGraph` (same nodes, same RoE gate) for operators who
want streaming, checkpointing, and resumable engagements. Both share identical
agents and state.

## MCP interface

`mcp_server.py` exposes Nemesis over the Model Context Protocol so other agents
(Claude Code, Codex, …) can drive it. The design rule is that **MCP is not a gap
in the gates**: the tool logic lives in plain `op_*` functions, and `op_run`
builds the same `Engine` used by the CLI, so every action passes the RoE scope
gate, the intensity gate, the sandbox, and the step cap identically.

- `NemesisContext.load()` requires an operator-approved RoE (`NEMESIS_ROE` /
  `--roe`); the server will not start without one.
- Exposed tools: `nemesis_show_roe`, `nemesis_scope_check`, `nemesis_list_tools`
  (all read-only) and `nemesis_run` (gated; **defaults to dry-run**). There is
  deliberately **no arbitrary-command tool** — that would bypass the
  target-extraction scope check.
- `op_*` functions are unit-tested offline without the `mcp` package;
  `build_server()` is a thin wrapper that registers them (supports the `mcp`
  SDK's `MCPServer`, and `FastMCP` on older `mcp`).

## Terminal UI

`tui/` is a separate Rust program (Ratatui) that runs `nemesis run` as a child process.
It holds no engagement logic of its own:

- It has no way to run a tool or a shell command, only the settings `nemesis run` takes.
- It never passes `--yes`. The CLI prints the scope it loaded and asks its question; the
  UI shows both and passes the operator's answer on.
- Stopping sends the CLI an interrupt, as Ctrl-C does, so the engine closes the egress
  firewall on its way out.

The UI recognizes the question by its `[y/N]:` ending. The `tui` CI job runs it against
the real CLI, so a change to the options or the question fails there.

## Extending Nemesis

- **Add a tool:** add an entry to a YAML catalog; agents pick it up by its phase.
  Execution still goes through the sandbox gate — no agent code changes.
- **Rate a tool's results:** add a parser to `tools.evidence.PARSERS`. Without
  one, the tool runs but its output never raises a finding's severity.
- **Add an agent:** subclass `Agent`, give it a `role`/`phase` and a system
  prompt, and wire it into `graph._make_agents` and the orchestrator pipeline.
- **Use another model or provider:** set `NEMESIS_MODEL` to a LiteLLM identifier
  for every role, or edit `config.MODEL_PROFILES` for a choice per role. For any
  OpenAI-compatible endpoint, set `NEMESIS_API_BASE` as well. Provider keys such as
  `OPENAI_API_KEY` are never sent there, only `NEMESIS_API_KEY`.

## Roadmap

- **Model-driven planner** that chooses phases, tools and targets iteratively,
  bounded by the RoE gate and the caps. _(shipped — `--planner model`.)_
- **YAML tool catalog** with per-tool intensity mapped to `max_intrusiveness`.
  _(shipped — `tools/catalog.yaml`, `--catalog`, `nemesis tools`.)_
- **Reproducible audit report & attack timeline** exported from a saved record.
  _(shipped — `nemesis export`.)_
- **MCP server** so other agents/IDEs can drive Nemesis within the same RoE.
  _(shipped — `nemesis mcp serve`, see **MCP interface** above.)_
- **Attack-chain graph** of how hosts, services and findings connect.
  _(shipped — in the HTML report, see **Audit trail** above.)_
- **Blue/verify loop** — feed findings to a defensive check that confirms a fix.

## Non-goals

- No bundled exploit payloads, malware, or detection-evasion tooling. Nemesis
  orchestrates standard, widely-available utilities inside an authorized scope;
  it is not a weaponization kit.
- No "bypass scope" or "ignore RoE" switch. The gate is the point.
