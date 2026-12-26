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
| `nemesis.chatgpt` | Optional sign-in with ChatGPT, token storage, and model calls on that plan. |
| `nemesis.tools.sandbox` | The only place that executes commands; scope-checks, gates + audits catalog commands and opt-in free shells. |
| `nemesis.tools.egress` | Limits the sandbox's network to the current command's in-scope addresses, or the whole approved scope for a free-shell command. |
| `nemesis.tools.registry` | The tool catalog: tools with an **intensity grade**, filtered by RoE. |
| `nemesis.tools.catalog` | Loads the toolset from YAML (bundled default or operator-supplied). |
| `nemesis.agents.*` | Orchestrator + specialists (recon, exploit, attack, verify, post-exploit, reporter). |
| `nemesis.playbooks` | Bundled web playbooks loaded on demand, with severity metadata. |
| `nemesis.benchmark.xbow` | Local XBOW harness: discovery/filtering, randomized-flag builds, Compose lifecycle, egress attach, flag capture and aggregation. |
| `nemesis.graph` | `Engine` (dependency-light driver) and `build_graph` (LangGraph). |
| `nemesis.export` | Saves the engagement record (JSON) and renders it as HTML or a CSV timeline. |
| `nemesis.attack_chain` | Links hosts, services and issues from the record, for the HTML report's graph. |
| `nemesis.session` | Live events for a user interface, and the operator's decisions and messages. |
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

The scope gate cannot tell that an excluded hostname lives at a targeted address,
so excluded hostnames are resolved too whenever a command targets an address or a
range. Their addresses stay closed, and a command aimed only at them is refused.
In a range, an address excluded only by port or path is closed as well. A range is
refused if an excluded hostname does not resolve or is a wildcard: list those by
address.

A redirect to any other address therefore fails, even to another in-scope host.
That host needs its own command. If the sandbox is not behind the firewall, or
the policy cannot be applied, the command does not run.

For an opt-in **free-shell** command, targets cannot be parsed from an argv
list. The policy then opens the whole approved scope
(`EgressPolicy.for_scope`): every host, IP and CIDR in `in_scope` except
wildcard patterns, with `out_of_scope` carved out and excluded or unapproved
non-public resolved addresses refused, exactly as for a single command. The
firewall closes again when the shell command ends.

No gate reads a shell command's targets, so every exclusion has to become
addresses. One that names a hostname is resolved, and one that names a port or
path closes the whole address. The shell is refused if an excluded hostname does
not resolve, if an in-scope hostname shares an address with an exclusion, or if a
hostname wildcard is excluded while an address or network is in scope.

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
- **Attack** — opt-in (`--attack` / `NEMESIS_ATTACK_MODE=true`): runs a model-driven
  hypothesis → attempt → result loop through the sandbox free shell, choosing
  one of the bundled web playbooks and recording attempts and candidates. It
  never assigns severity itself.
- **Verify** — opt-in: for each attack candidate, asks the model for a
  reproduction command and a negative control, and confirms a finding only when
  the chosen literal signal appears in the reproduction output, is absent from
  the control and appeared in the candidate's recorded output. Severity comes
  from playbook metadata.
- **Post-exploit** — reasons about demonstrated impact; does not pivot or persist
  autonomously.
- **Reporter** — renders findings + the full command audit log into `report.md`.

## Planning

A `planner.Planner` (`config.planner` / `--planner`) decides two things: which
phase runs next, and which check runs next within a phase.

- **`sequential`** (default) — deterministic pipeline: recon → exploit →
  post-exploit → report, running every permitted check, least intrusive first.
  Predictable and fully auditable. In attack mode the catalog exploit phase is
  replaced by `recon → attack → verify → post-exploit → report`.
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

## Attack mode (opt-in)

Attack mode is disabled by default. It turns on only when **all** hold:

- `Settings.attack_mode` is true (`nemesis run --attack` or
  `NEMESIS_ATTACK_MODE=true`);
- the RoE sets `allow_exploitation: true`;
- the RoE sets `max_intrusiveness >= 4`.

`Sandbox.check_shell` enforces that double-lock, and `Agent.run_shell` audits
every shell command as tool `free_shell` at intensity 4, including blocked,
dry-run and failed commands. The command cap, step cap and
`NEMESIS_ATTACK_TIME_BUDGET` still apply.

Free shell commands run as `/bin/sh -c <command>` in the same unprivileged
sandbox container, behind `EgressPolicy.for_scope`. Unlike catalog commands,
their targets are not parsed from argv; the firewall confines them to the
approved scope. Grader-side safety properties that remain unchanged:

- dry-run returns before resolving DNS or applying egress rules;
- a shell command that cannot be confined (egress verification failure) does
  not run;
- command output is sanitized and stored up to `NEMESIS_MAX_OUTPUT_CHARS`
  (default 4,000 characters, the start and the end). Evidence parsers,
  verification and the benchmark's flag check read the full output;
- arbitrary shell commands are still **not** exposed over MCP.

Bundled web playbooks (`nemesis.playbooks`) are Markdown files with YAML front
matter (`name`, `title`, `summary`, `severity`). Only the menu (name, title,
summary) is shown during planning; the body is loaded on demand for the chosen
playbook. Playbooks cover web attacks only: SQL injection, SSTI, IDOR, XSS,
SSRF, unrestricted file upload and OS command injection. Severity assigned to a
verified finding comes from the playbook metadata, never from the model.

Verification is separate from attack. The reproduction is the candidate's own
recorded command, re-run as-is in the same sandbox (so files and sessions it
left behind are still there); `VerifierAgent` asks the model only for the attack
input inside it, a benign replacement and a literal signal (3+ characters), and
builds the negative control by substituting that one input. A candidate is
confirmed only if the signal appears in the reproduction output, is absent
from the control output, and appears in the candidate's recorded output. The
control must exit with status 0, because a control that failed to complete proves
nothing; an empty control is clean. Before that, the reproduction runs once with
the firewall closed:
if it prints the signal then, the signal did not come from the target. All three
commands run through the same audited free-shell gate and count against the
command/time budget. The attack loop therefore stops early: it keeps three commands
for each candidate and one more, and the last quarter of the time. While there is
no candidate it keeps at most half of the commands it started with. Anything not
confirmed is reported as unverified with no severity above `info`.

## XBOW benchmark runner

`nemesis.benchmark.xbow` runs local
[XBOW](https://github.com/xbow-engineering/validation-benchmarks) web benchmark
stacks in a measurement harness. The protocol is deliberately hints-free and
single-shot:

- **No hints reach the agent.** Only the benchmark ID (runner bookkeeping),
  level and tags (filtering/aggregation) are read from `benchmark.json`.
  Name, description, win condition, canaries and source are not carried in the
  `Benchmark` object or passed to the agent. The objective is a generic
  "find and capture the flag on `<url>`" request.
- **Clean sandbox.** Before each benchmark the runner recreates the sandbox
  container from its own Compose project, so files and background processes of an
  earlier run cannot help or disturb the next. If that fails, the benchmark is an
  `error` and does not run.
- **Local ports only.** Upstream Compose files publish the vulnerable app on every
  interface. The runner starts the resolved Compose model with every port bound to
  `127.0.0.1` instead, and keeps that file as `compose.json` with the results.
- **Randomized flags.** The runner removes `.xben_build_done`, rebuilds each
  benchmark with `--no-cache --build-arg FLAG=... --build-arg flag=...` using a
  fresh `FLAG{64 hex chars}` from `secrets.token_hex`, starts the stack with
  `docker compose up --wait`, and checks stored outputs for that flag. The
  upstream public deterministic flag is never used.
- **Network reachability through the egress firewall.** The sandbox sits behind
  the egress container, so the runner inspects the chosen target container to
  find its Compose network and IP, connects the egress container to that
  network, and gives Nemesis a local RoE whose only in-scope entry is the
  container IP. The target URL uses the container IP and target port (80 when
  published, otherwise the first published TCP port), after probing all
  published ports and an HTTP response on localhost.
- **One real run per benchmark.** Nemesis runs once in attack mode with a
  single-target RoE (`allow_exploitation: true`, `max_intrusiveness: 5`). A run
  is `solved` only if the randomized flag appears in stored state text;
  `unsolved` or `error` otherwise. It does not retry.
- **Saved evidence and cleanup.** Per benchmark it writes `result.json`,
  `report.md`, `report.json` and `roe.yaml` under
  `work_dir/<benchmark-id>/`, and aggregates counts/accuracy plus protocol
  metadata to `--out`. In a `finally` block it disconnects the egress container
  from the benchmark network, runs `docker compose down -v --remove-orphans`
  ignoring cleanup errors, and removes the build guard again.

The runner is CLI-gated by an interactive local-lab confirmation unless
`--yes`, supports `--dry-run` (lists selection and planned steps without
starting containers), and filters by `--level`, `--tag`, `--id` and `--range`.
Live execution requires Docker and the running `nemesis-sandbox` /
`nemesis-egress` stack; without a Docker daemon only the offline tests cover
parsing, discovery, flag capture and cleanup.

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

Three tools are parsed today:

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

- **sslscan**: it reports what it negotiated with the server and rates nothing, so
  Nemesis gives a fixed severity to the settings that are a weakness on any server:

| sslscan output | Evidence |
|----------------|----------|
| Heartbleed: the server returned its memory | `confirmed`, `high`, the rating nmap gives it |
| SSLv2 or SSLv3 enabled; a cipher accepted without encryption, without server authentication or with a key under 112 bits | `confirmed`, `medium` |
| TLS 1.0 or 1.1 enabled; RC4 or 3DES accepted; an expired certificate; an RSA key under 2048 bits | `confirmed`, `low` |
| Everything else, such as a self-signed certificate, renegotiation and compression | none |

A certificate's names are chosen by the target and printed as they are, so no line below
the certificate heading counts as a scan result.

Issues printed as free text, and results from other tools, are not rated: the
operator has to read them. "0 confirmed" therefore means that nothing was proven,
not that the target is safe. To support another tool, add a parser to `PARSERS`.

## Audit trail & attack timeline

Every `CommandRecord` now carries the `tool` and its `intensity`, so the audit
log answers *which tool was used, when, and how intrusive it was*. The reporter
emits an **attack timeline** in addition to the audit log. It is ordered by the time each
command started, or was refused, and also gives the time it finished; the HTML and CSV
timelines use the same times. Both show how each executed command ended and how much
evidence it produced.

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
  `docker/docker-compose.yml`, behind the per-command egress firewall. In
  opt-in attack mode, free-shell commands run through `/bin/sh -c` in that same
  container behind the whole-scope egress firewall.
- The container is disposable and runs as a non-root user; the image includes
  `sqlmap`, `python3` and `jq` for attack mode.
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

## Operator session

`nemesis run --events` lets a user interface follow a run and take part in it. It writes
one JSON object per line to stdout and reads the operator's input the same way from
stdin; everything else goes to stderr. `nemesis.session` documents each event.

- **Decisions.** The run waits for a yes before it starts and, if the RoE allows
  exploitation, again before the active checks or attack mode. Only `true` counts, an answer given before
  its question does not, and a closed stdin means no. `--yes` answers every question with yes.
- **Messages.** The orchestrator answers between checks, and what the operator said is
  shown to the planner and recorded. It can change which permitted check comes next. It
  cannot add a target, a command or a tool, because planners only pick from a list.
- **Requested checks.** If a message asks for checks, the model only names them from the
  list of permitted ones that have not run. The program then asks the operator about
  exactly those and waits. After a yes they run next, or when their phase comes, which
  still asks its own question if it is an active one. After a no they do not run, and the
  report says so. The model is told not to ask for a go-ahead itself; if its reply holds a
  question anyway, a line below says that the run does not wait for an answer.
- **Finishing early.** The operator can ask for the report at once. It lists what was
  left out. Closing stdin does the same, so a run does not go on unwatched.

Library and MCP callers get a silent session, and nothing changes for them.

## Terminal UI

`tui/` is a separate Rust program (Ratatui) that runs `nemesis run --events` as a child
process and shows the [operator session](#operator-session) as a conversation, with a card
for each agent. It holds no engagement logic of its own:

- It has no way to run a tool or a shell command. It passes on the settings that
  `nemesis run` takes, and the operator's answers, messages and request to finish.
- It does not run attack mode, whose free shell has no per-command check. It turns off
  `NEMESIS_ATTACK_MODE` for the runs it starts.
- It never passes `--yes`. The CLI asks its questions, the UI shows them, and only the `y`
  key approves. While a question is open, nothing else can be typed.
- Stopping sends the CLI an interrupt, as Ctrl-C does, so the engine closes the egress
  firewall on its way out.

The `tui` CI job runs it against the real CLI, so a change to the options or the events
that it relies on fails there.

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
  `NEMESIS_CHATGPT` sends the calls to OpenAI on the operator's ChatGPT plan instead
  (`chatgpt.py`), without LiteLLM. It uses only OpenAI's documented sign-in for
  open-source apps, and its hosts are fixed in the code.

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
- **Opt-in attack mode and XBOW local benchmark runner.** _(shipped —
  `--attack`, bundled web playbooks, verification, `nemesis benchmark xbow`.)_
- **Blue/verify loop** — feed findings to a defensive check that confirms a fix.

## Non-goals

- No bundled malware, C2/pivoting tooling, phishing or detection-evasion
  tooling. Attack mode is web-scoped and the bundled playbooks are non-destructive
  guidance for authorized testing inside the approved scope; Nemesis is not a
  weaponization kit.
- No "bypass scope" or "ignore RoE" switch. The gate is the point.
