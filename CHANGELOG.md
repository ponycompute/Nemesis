# Changelog

Notable changes to this project. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/). No version has been
released yet.

## [Unreleased]

### Added

- Autonomous engagement engine with recon, exploit, post-exploit and reporter
  agents, plus an equivalent LangGraph `StateGraph` (#1).
- Model-driven planner that picks phases and individual checks (#2, #10).
- YAML tool catalog with intensity grades and an attack timeline (#3).
- Egress firewall that confines the sandbox to in-scope addresses (#5).
- MCP server that exposes Nemesis through the same safety gates (#7).
- Web checks on any port where a service scan finds HTTP (#12).
- Saved engagement records, exported as HTML reports and CSV timelines with
  `nemesis export` (#13).
- Attack chain graph in the HTML report: hosts, services and the issues reported on
  them, with confirmed and suspected issues kept apart.
- Opt-in attack mode (`--attack` / `NEMESIS_ATTACK_MODE=true`): free shell in
  the sandbox confined by a whole-scope egress policy, model-driven web attack
  loop with bundled playbooks (SQLi, SSTI, IDOR, XSS, SSRF, file upload, command
  injection), and separate reproduction + negative-control verification.
- XBOW local benchmark runner (`nemesis benchmark xbow`): hints-free single-shot
  runs with randomized flags, Compose/egress lifecycle and per-target results.
- `NEMESIS_MAX_OUTPUT_CHARS` and `NEMESIS_ATTACK_TIME_BUDGET` settings.
- The executive summary is compared with the audit log. Reports list every statement
  about which checks ran that the log contradicts. This adds one model call per run.
- `nemesis-tui`, a terminal UI (Rust, Ratatui) in which a run is a conversation: each agent
  shows its checks and evidence live, and you can answer, steer and ask. It drives the
  `nemesis` CLI, so all safety gates apply.
- `NEMESIS_API_BASE` and `NEMESIS_API_KEY` send model calls to any OpenAI-compatible
  endpoint, such as a local model server, a gateway or a subscription proxy.
- `nemesis chatgpt login` and `NEMESIS_CHATGPT` run model calls on your ChatGPT plan through
  OpenAI's official sign-in for open-source apps (preview).
- `nemesis run --events` reports a run live as JSON lines and lets the operator answer
  questions, send messages and ask for the report early. It asks again before active
  vulnerability checks.

### Changed

- Attack mode uses the phase order recon → attack → verify → post-exploit →
  report; the default pipeline is unchanged.
- The sandbox image adds `sqlmap`, `python3` and `jq` for attack mode.
- `nemesis run` checks its options before it asks to confirm the scope, not after.
- Findings are rated from what tools report, not from what the RoE permits (#8).
- nikto results count as evidence: proven file upload and deletion are rated `low`,
  and other reported vulnerabilities are listed as suspected.
- sslscan results count as evidence: Heartbleed is rated `high`, SSLv2, SSLv3 and ciphers
  that do not protect the connection `medium`, and TLS 1.0 or 1.1, RC4, 3DES, short RSA keys
  and expired certificates `low`. They used to be reported as not confirmed.
- The default `eco` profile uses Claude Opus 4.8 instead of Claude Sonnet 5.5 for the
  exploit, post-exploit and reporter agents, because Sonnet 5.5's safety filter declined
  their requests in a live run. A run costs more than before.

### Fixed

- A check that the operator asks for during a run waits for a yes. Before, the orchestrator
  asked whether to go ahead, but the planner ran the check without an answer. The terminal
  UI ignores a `y` in the first second of a question, as it may belong to a message.
- The timeline in the Markdown report uses the time each command started, like the HTML and
  CSV timelines. It used the time the command finished.
- Verification re-runs the candidate's own recorded command instead of a model-written
  reproduction, and derives the negative control by substituting only the attack input,
  so a flag captured by a stateful multi-step attack is reproduced instead of lost to a
  simpler rewrite that no longer reaches it. A direct capture that ends the attack loop
  is routed to verification via its signal. An SSRF playbook was added, the authorized
  free shell is named in the agent context so the report no longer calls it unauthorized,
  and impact analysis receives the confirmed evidence.
- `nemesis run`, `benchmark xbow` and `mcp serve` no longer ignore `NEMESIS_DRY_RUN`,
  `NEMESIS_PLANNER`, `NEMESIS_PROFILE` and `NEMESIS_CATALOG_PATH` when the matching
  option is not given. An MCP client cannot turn off the operator's `NEMESIS_DRY_RUN`.
- In attack mode, exclusions given as a hostname, port or path now close the
  addresses behind them. The free shell is refused if an exclusion cannot be
  turned into addresses.
- Commands on an address or range are kept away from excluded hostnames that live
  there. A range scan is refused if an excluded hostname cannot be resolved or is a
  wildcard.
- The attack loop keeps commands and time for verification, and assesses its last
  attempt.
- Long output is stored as its start and end instead of only its start. Verification
  and the XBOW flag check read all of it.
- The XBOW runner recreates the sandbox before each benchmark.
- Issues confirmed by verification appear in the attack chain graph, and count as
  confirmed evidence in the audit log and CSV timeline.
- Attack verification no longer confirms a finding when the negative control failed
  or printed nothing, or when the reproduction prints the signal without reaching the
  target.
- Agents now see which checks ran in the whole engagement, and which were left out.
  Without it, a summary could call a check outstanding that had run in an earlier phase.
- The model planner now sees tool output when it picks a phase. Without it, a run could
  skip validation and report nothing even though recon had seen a vulnerability.
- Scope gate gaps for ranges, option values and extra targets (#4).
- `nmap` inside the confined sandbox (#6).
- Mistyped RoE files and unsafe catalog entries are refused (#9).
- Problems found by a full engagement against lab targets (#11).
- Provider keys in `.env` are used, as the install steps say; before, only
  exported variables were.
- A model reply that is refused or empty is reported as such, instead of as an
  empty analysis or an invalid planner choice.
