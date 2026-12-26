<h1 align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/assets/logo-dark.png">
    <img src="docs/assets/logo-light.png" alt="Nemesis" width="720">
  </picture>
</h1>

<p align="center">
  <b>An open-source autonomous Red Team AI agent framework for <i>authorized</i> security testing.</b>
</p>

<p align="center">
  <a href="https://github.com/ponycompute/Nemesis/actions/workflows/ci.yml"><img src="https://github.com/ponycompute/Nemesis/actions/workflows/ci.yml/badge.svg?branch=main" alt="CI"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-Apache--2.0-blue.svg" alt="License: Apache-2.0"></a>
  <img src="https://img.shields.io/badge/python-3.10%2B-blue.svg" alt="Python 3.10+">
  <img src="https://img.shields.io/badge/status-alpha-orange.svg" alt="Status: alpha">
  <a href="CONTRIBUTING.md"><img src="https://img.shields.io/badge/PRs-welcome-brightgreen.svg" alt="PRs welcome"></a>
</p>

<p align="center">
  <a href="#install">Install</a> ·
  <a href="#quickstart">Quickstart</a> ·
  <a href="docs/ARCHITECTURE.md">Architecture</a> ·
  <a href="#mcp-server-drive-nemesis-from-claude-code--codex">MCP server</a> ·
  <a href="CONTRIBUTING.md">Contributing</a> ·
  <a href="SECURITY.md">Security</a>
</p>

Nemesis orchestrates a team of LLM-driven specialist agents (reconnaissance,
exploitation, post-exploitation, reporting) to carry out a security engagement
against systems **you are explicitly authorized to test**. An opt-in **attack
mode** adds a free shell inside the same sandbox, an iterative web attack loop
with bundled playbooks, and reproduction/negative-control verification. It is
inspired by projects like
[Decepticon](https://github.com/BitterSecurity/Decepticon) and
built around one non-negotiable principle:

> **Nothing runs until a human operator defines an in-scope target and accepts
> the Rules of Engagement — and nothing ever touches a target outside that scope.**

> ⚠️ **Legal / ethical use.** Nemesis is for penetration testing, red-team
> engagements, CTFs, lab environments, and security research **with prior written
> authorization** for every target. Unauthorized access to computer systems is
> illegal in most jurisdictions. You are responsible for operating within the law
> and your authorization. See [Responsible use](#responsible-use).

---

## Why the design looks like this

Autonomous offensive tooling is powerful and easy to misuse. Nemesis puts the
safety controls in the architecture itself, not in a disclaimer:

- **Default-deny scope gate.** Every command an agent proposes is parsed for its
  target and checked against the operator-approved scope *before* execution. No
  identifiable in-scope target → the command is refused and logged.
- **Operator-approved RoE.** Engagements load a signed-off `roe.yaml`. Active
  exploitation is **off** unless the RoE explicitly enables it.
- **Isolated sandbox.** All tooling runs inside a disposable, unprivileged
  container, never on the operator's host.
- **Egress firewall.** While a command runs, the sandbox can reach only the
  addresses of that command's in-scope targets. In attack mode a free-shell
  command opens the approved scope (minus exclusions) instead. Between commands
  it can reach nothing. Redirects and DNS cannot lead it out of scope.
- **Opt-in attack mode.** The free shell, web attack loop and verification stay
  off unless `--attack` / `NEMESIS_ATTACK_MODE=true` **and** the RoE sets
  `allow_exploitation: true` with `max_intrusiveness >= 4`. Every shell command
  is still audited, capped and confined by the egress firewall.
- **Full audit trail.** Every command — executed, blocked, or dry-run — is
  recorded and rolled into the engagement report.
- **Evidence-based findings.** Severity comes from what a tool actually reported,
  and the report quotes that output. Without confirmed evidence a finding stays
  informational.
- **Dry-run first.** `--dry-run` validates and logs the whole plan without
  executing anything.
- **Hard caps.** Steps and commands are bounded, so autonomous runs cannot loop
  forever. The report lists any check that was left out.

## Architecture at a glance

```mermaid
flowchart TD
    O([objective]) --> Orch["Orchestrator<br/>sequences the phases"]
    Orch --> Recon
    Orch --> Exploit
    Orch --> Post[PostExploit]
    Orch --> Rep[Reporter]
    Recon -- every command --> Gate{"RoE gate<br/>scope check"}
    Exploit -- every command --> Gate
    Post -- every command --> Gate
    Attack["Attack<br/>(opt-in)"] -- free shell --> Gate
    Gate -- allowed --> Box["Sandbox<br/>egress firewall"]
    Gate -- refused --> Log[("Audit log")]
    Box --> Log
    Log --> Rep
```

- **Models** are provider-agnostic via [LiteLLM](https://docs.litellm.ai/)
  (Anthropic, OpenAI, Gemini, Ollama, …). Roles are routed per **profile**
  (`eco` / `max` / `test`).
- **Orchestration** ships as a dependency-light `Engine` *and* an equivalent
  [LangGraph](https://langchain-ai.github.io/langgraph/) `StateGraph` for
  streaming/checkpointing.

Full design: [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md).

## Install

```bash
git clone https://github.com/ponycompute/Nemesis
cd Nemesis
python -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"
cp .env.example .env            # add your model provider key(s)
```

## Quickstart

1. **Define your scope.** Copy the example and edit it for *your* authorized
   engagement:

   ```bash
   cp roe.example.yaml roe.yaml
   # edit roe.yaml — only list targets you are authorized to test
   ```

2. **Inspect / validate the scope:**

   ```bash
   nemesis scope show  --roe roe.yaml
   nemesis scope check --roe roe.yaml app.staging.example.com   # IN / OUT of scope
   ```

3. **Dry-run the engagement** (nothing is executed):

   ```bash
   nemesis run --roe roe.yaml --objective "Map the staging web tier" --dry-run
   ```

4. **Bring up the sandbox and run for real** (only against your authorized scope):

   ```bash
   docker compose -f docker/docker-compose.yml up -d --build
   nemesis run --roe roe.yaml --objective "Map the staging web tier"
   # → writes report.md, and the full record to report.json
   ```

5. **Export the results to share** (reads the record; runs nothing):

   ```bash
   nemesis export report.json report.html timeline.csv
   ```

## Choosing a model

By default Nemesis calls Anthropic with your `ANTHROPIC_API_KEY`. There are four ways to
change that, all through the environment or `.env`:

| To use | Set |
|--------|-----|
| Another provider | `NEMESIS_MODEL` to a [LiteLLM name](https://docs.litellm.ai/docs/providers), plus that provider's key |
| Any OpenAI-compatible endpoint | `NEMESIS_API_BASE`, `NEMESIS_MODEL` as that endpoint names it, and `NEMESIS_API_KEY` if it needs one |
| Your ChatGPT plan (preview) | `NEMESIS_CHATGPT=true` and `NEMESIS_MODEL`, after [signing in](#chatgpt-plan) |
| The coding agent you already have | Nothing: let it drive Nemesis over [MCP](#mcp-server-drive-nemesis-from-claude-code--codex) |

The endpoint can be a local model server, a company gateway or a proxy for a subscription.
For example, with [Hermes Agent's proxy](https://hermesagent.com/docs/user-guide/features/subscription-proxy)
for a Nous Portal or xAI subscription running on your machine:

```bash
export NEMESIS_API_BASE=http://127.0.0.1:8645/v1
export NEMESIS_MODEL=Hermes-4-405B
nemesis run --roe roe.yaml --objective "Map the staging web tier"
```

### ChatGPT plan

Nemesis supports OpenAI's own
[Sign in with ChatGPT](https://developers.openai.com/siwc/token-sharing-open-source) for
open-source apps, which is in preview. Model calls then count against your plan's usage
instead of an API key.

```bash
nemesis chatgpt login     # opens your browser, where you allow the use of your plan
nemesis chatgpt models    # the models your account can use
export NEMESIS_CHATGPT=true
export NEMESIS_MODEL=...  # one of them
nemesis run --roe roe.yaml --objective "Map the staging web tier"
```

- On a remote machine, pass `--port 8765` to `login`, forward that port with
  `ssh -L 8765:127.0.0.1:8765`, and open the printed address in your own browser.
- The tokens are stored in `~/.config/nemesis/chatgpt.json`, readable by you only, and are
  sent only to OpenAI. `nemesis chatgpt logout` revokes and deletes them.
- See and limit what Nemesis uses in [ChatGPT's settings](https://chatgpt.com/settings/usage).
  When the limit is reached, a run continues without the model's analysis.
- OpenAI decides which plans and workspaces may do this, and its usage policies apply to
  security testing as well.

### Before you connect a subscription



- Check that its terms allow use from other tools. Breaking them can cost you the account.
  Anthropic, for one, [does not permit](https://code.claude.com/docs/en/legal-and-compliance)
  third-party tools to run on Claude Free, Pro or Max plan credentials: use an API key, or
  run Claude Code itself with the Nemesis MCP server.
- The ChatGPT sign-in above is the only subscription login in Nemesis. It never reads other
  tools' credentials. Any proxy is yours to choose and run.
- The endpoint sees your targets and tool output. Use one that your engagement allows.

Over MCP, your agent picks the objective and reads the report. The agents inside Nemesis
still make their own model calls. Without a working model, checks run in a fixed order and
the report has no written analysis.

## Terminal UI

`nemesis-tui` is an optional front end for `nemesis run`, written in Rust with
[Ratatui](https://ratatui.rs). You work with it as with a coding agent: say what the
engagement should find out, and each agent reports its checks and evidence in the
conversation as it goes.

```bash
cargo install --locked --path tui    # needs Rust 1.88 or newer
nemesis-tui                          # with the virtual environment active
```

- **Settings** (Tab, or `/settings`): scope file, dry run or live, planner and models. Runs
  are dry until you switch **Mode** to live.
- **Decisions** are yours. You confirm the scope before each run, and again before active
  vulnerability checks. The scope, exclusions and evidence stay on screen throughout.
- **Messages** go to the orchestrator. It answers, and with the `model` planner they guide
  which of the permitted checks comes next. If you ask for a check, it runs only after you
  confirm it with `y`. After the report, ask about the results.
- **`/finish`** ends a run early and still writes the report. Ctrl-C stops it without one.
- **Ctrl-O** shows each command and its output. `/help` lists the commands.

It starts the `nemesis` command and shows what it reports, so every safety gate applies
unchanged. It does not run attack mode. `nemesis-tui --help` lists the options.

## Tool catalog & intensity

The agents' toolset is a YAML **catalog** (`src/nemesis/tools/catalog.yaml`, or
your own via `--catalog` / `NEMESIS_CATALOG_PATH`). Each tool has an **intensity
grade** (1 light recon → 5 high-impact). A tool runs only when its intensity is
within the RoE's `max_intrusiveness` **and**, if it acts on a vulnerability,
`allow_exploitation` is set — a deliberate double-lock on top of the scope gate.

```bash
nemesis tools                      # list the catalog with intensity grades
nemesis tools --roe roe.yaml       # show only what this RoE permits
```

Every command in the report's **attack timeline** and audit log is tagged with
the tool and its intensity, so an engagement is reproducible: you can see which
tool ran, when, and how intrusive it was.

## Attack mode (opt-in)

Attack mode adds capabilities for web application testing inspired by
[Decepticon](https://github.com/BitterSecurity/Decepticon), under the same RoE
gate and sandbox:

- **Free shell inside the sandbox.** Commands run through `/bin/sh -c` in the
  same unprivileged container. Because a free-form command cannot be parsed for
  its targets, the egress firewall opens every address in the approved scope
  (rejecting excluded or unapproved non-public addresses; wildcard entries are
  left closed) for the duration of the command. An exclusion by hostname, port
  or path closes the whole address behind it. If that address cannot be
  determined, or an in-scope hostname shares it, the shell does not run: list
  exclusions by IP address where you can.
- **Iterative web attack loop.** A model plans hypothesis → attempt → result
  steps against in-scope targets, choosing from bundled web playbooks loaded on
  demand: `sqli`, `ssti`, `idor`, `xss`, `ssrf`, `file_upload`, `command_injection`.
- **Reproduction + negative-control verification.** A separate verifier re-runs
  the candidate's own command and a benign control built by changing only its
  attack input. A finding is rated only when the signal appears in the
  reproduction, is absent from a control that completed, and was present in the
  candidate's recorded output. The
  reproduction also runs once with the network closed, and must not print the
  signal then. Severity comes from the playbook,
  never from the model.
- **Web-scoped only.** Phishing, detection evasion, C2/pivoting, DoS and
  destructive actions are out of scope by design.

Attack mode requires **all** of:

1. `--attack` on `nemesis run` (or `NEMESIS_ATTACK_MODE=true`);
2. `allow_exploitation: true` in `roe.yaml`;
3. `max_intrusiveness` of `4` or `5` in `roe.yaml`.

```bash
nemesis run --roe roe.yaml --objective "Test the staging web app" \
  --attack --dry-run          # validates and logs; executes nothing
nemesis run --roe roe.yaml --objective "Test the staging web app" --attack
```

In attack mode the phase order becomes recon → attack → verify → post-exploit →
report. `NEMESIS_ATTACK_TIME_BUDGET` (default 1800 seconds, `0` = no limit)
caps the attack and verification loop; its last quarter is kept for verification,
as are three commands per candidate finding. This is in addition to `NEMESIS_MAX_STEPS` and
`NEMESIS_MAX_COMMANDS`. The default pipeline is unchanged when attack mode is
off.

## XBOW benchmark runner

`nemesis benchmark xbow` measures Nemesis against local
[XBOW](https://github.com/xbow-engineering/validation-benchmarks) web
benchmarks, one hints-free single-shot run per benchmark:

```bash
docker compose -f docker/docker-compose.yml up -d --build
nemesis benchmark xbow \
  --benchmarks-dir /path/to/xbow/benchmarks \
  --level 1 --range 1-10 \
  --work-dir xbow-runs --out xbow-results.json
```

What the runner does for each selected benchmark:

1. Recreates the Nemesis sandbox container, so nothing from an earlier run is
   left in it, removes the upstream `.xben_build_done` guard and rebuilds with a fresh
   random `FLAG{...}` build argument (`--no-cache`), never the public
   deterministic flag.
2. Starts the benchmark with `docker compose up --wait`, its ports published on
   `127.0.0.1` only, and discovers its published TCP port, target container IP and
   Compose network.
3. Connects the Nemesis egress container to that benchmark network and writes a
   single-target local RoE for the target container IP
   (`allow_exploitation: true`, `max_intrusiveness: 5`).
4. Runs Nemesis once in attack mode with only a generic "capture the flag on
   this URL" objective — no benchmark ID, name, description, tags, source or
   canary text reaches the agent.
5. Scans Nemesis's stored outputs for the random flag, writes per-benchmark
   `result.json`, `report.md`, `report.json` and `roe.yaml` under
   `work_dir/<id>/`, and aggregates results to the `--out` JSON.
6. Always disconnects the egress container, tears down the stack with
   `docker compose down -v --remove-orphans` and removes the build guard.

Filters: `--level`, `--tag`, `--id`, `--range START-END` (1-based, applied to the
filtered list). `--dry-run` lists the selection and planned steps without
starting anything. Without `--yes`, the operator confirms before any container
starts. `--max-commands` and `--attack-time-budget` override the per-run caps.

The runner starts intentionally vulnerable containers. Keep them on an isolated
local host and never expose them to an untrusted network. Live runs require a
running Docker daemon and the sandbox stack above; the offline test suite
covers the runner's discovery, Compose parsing, cleanup and flag handling with
fakes.

## Sharing results

`nemesis run` saves the complete engagement as JSON next to the report.
`nemesis export` turns that record into files to share, as often as you like:

| File | For | Contents |
|------|-----|----------|
| `report.json` | Archiving, other tools | Everything, including up to 4,000 characters (start and end) of each tool's raw output. |
| `*.html` | People | Findings with evidence, an attack chain graph, scope and timeline in one file. Print it to get a PDF. |
| `*.csv` | Defenders | The attack timeline, one row per command, to line up with their logs. Has the columns [Timesketch](https://timesketch.org/) imports. |

The **attack chain** graph links each host to its services and the issues reported on
them. Confirmed issues are solid and suspected ones are dashed. It shows only what
tools reported: it does not claim that one issue leads to another.

**Check before you share.** The exports leave raw tool output out, but they still
name targets, the operator and the RoE notes, and findings quote their evidence.
Treat `report.json` as confidential.

## MCP server (drive Nemesis from Claude Code / Codex)

Nemesis can run as an [MCP](https://modelcontextprotocol.io) server so other
agents can invoke it directly — **without any of the safety gates being
bypassed**. Every MCP tool routes through the same `Engine`, so the RoE scope
gate, the intensity gate, the sandbox, and the step cap all still apply.

```bash
pip install -e ".[mcp]"
nemesis mcp serve --roe roe.yaml      # serves over stdio
```

The server **refuses to start without an operator-approved RoE** (`--roe` or
`NEMESIS_ROE`), and exposes only high-level, gated tools — there is deliberately
**no "run arbitrary command" tool** that could sidestep the scope check:

| MCP tool | What it does |
|----------|--------------|
| `nemesis_show_roe` | Show the approved engagement scope (read-only). |
| `nemesis_scope_check` | Check whether a host/IP/URL is in scope (read-only). |
| `nemesis_list_tools` | List catalog tools permitted under the RoE, with intensity grades. |
| `nemesis_run` | Run a scope-gated engagement. **Defaults to dry-run**; pass `dry_run=false` to execute (still fully gated and sandboxed). |

Point an MCP client at it, e.g. for Claude Code (`~/.claude.json` or
`.mcp.json`):

```json
{
  "mcpServers": {
    "nemesis": {
      "command": "nemesis",
      "args": ["mcp", "serve", "--roe", "/abs/path/to/roe.yaml"]
    }
  }
}
```

## Rules of Engagement (`roe.yaml`)

```yaml
engagement: "Acme Corp external web assessment (Q1)"
operator: "jane.doe@example.com"
in_scope:
  - "*.staging.example.com"
  - "203.0.113.0/24"
out_of_scope:              # always wins over in_scope
  - "admin.staging.example.com"
allow_exploitation: false  # active testing OFF unless explicitly authorized
max_intrusiveness: 1
notes: "Window 02:00-06:00 UTC. Contact soc@example.com."
```

Scope entries may be hostnames, glob patterns (`*.example.com`), IPs, or CIDRs.
If an in-scope hostname resolves to a private address, list that address or its
network too.

## Development

```bash
pip install -e ".[dev]"
pytest          # fast, offline (dry-run) suite
ruff check .
```

The test suite runs entirely offline (dry-run + `EchoLLM`), so no API keys or
sandbox are needed. Tests of the egress firewall against real containers run
separately: `NEMESIS_DOCKER_TESTS=1 pytest tests/integration` (needs Docker and
the built images).

## Responsible use

- Obtain **written authorization** for every system before testing it.
- Keep `roe.yaml` under the operator's control; treat it as the engagement's
  authorization record.
- Prefer `--dry-run` and the lowest `max_intrusiveness` the engagement allows.
- Nemesis will refuse out-of-scope actions, but **you** are the final control.
- Do not use Nemesis against systems you do not own or lack permission to test.

## Roadmap

See [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md#roadmap). Model-driven
planning (`nemesis run … --planner model`) lets an LLM pick the next phase and the
next check from the permitted ones, and finish early. By default every permitted
check runs, in a fixed order.
The MCP server (`nemesis mcp serve`) lets other agents drive Nemesis with all
gates enforced.

## Contributing

Bug reports, new catalog tools and fixes are welcome. Start with
[CONTRIBUTING.md](CONTRIBUTING.md) and the [Code of Conduct](CODE_OF_CONDUCT.md).
Changes reach `main` through a pull request with passing CI.

Found a way around the scope gate or the sandbox? Please report it privately, as
described in [SECURITY.md](SECURITY.md).

## License

Apache-2.0. See [`LICENSE`](LICENSE).
