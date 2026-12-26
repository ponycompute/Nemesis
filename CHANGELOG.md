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
  loop with bundled playbooks (SQLi, SSTI, IDOR, XSS, file upload, command
  injection), and separate reproduction + negative-control verification.
- XBOW local benchmark runner (`nemesis benchmark xbow`): hints-free single-shot
  runs with randomized flags, Compose/egress lifecycle and per-target results.
- `NEMESIS_MAX_OUTPUT_CHARS` and `NEMESIS_ATTACK_TIME_BUDGET` settings.

### Changed

- Attack mode uses the phase order recon → attack → verify → post-exploit →
  report; the default pipeline is unchanged.
- The sandbox image adds `sqlmap`, `python3` and `jq` for attack mode.
- Findings are rated from what tools report, not from what the RoE permits (#8).
- nikto results count as evidence: proven file upload and deletion are rated `low`,
  and other reported vulnerabilities are listed as suspected.

### Fixed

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
- Scope gate gaps for ranges, option values and extra targets (#4).
- `nmap` inside the confined sandbox (#6).
- Mistyped RoE files and unsafe catalog entries are refused (#9).
- Problems found by a full engagement against lab targets (#11).
