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
- The executive summary is compared with the audit log. Reports list every statement
  about which checks ran that the log contradicts. This adds one model call per run.
- `nemesis-tui`, a terminal UI (Rust, Ratatui) to set up, confirm and follow a run. It
  drives the `nemesis` CLI, so all safety gates apply.
- `NEMESIS_API_BASE` and `NEMESIS_API_KEY` send model calls to any OpenAI-compatible
  endpoint, such as a local model server, a gateway or a subscription proxy.

### Changed

- Findings are rated from what tools report, not from what the RoE permits (#8).
- nikto results count as evidence: proven file upload and deletion are rated `low`,
  and other reported vulnerabilities are listed as suspected.
- The default `eco` profile uses Claude Opus 4.8 instead of Claude Sonnet 5.5 for the
  exploit, post-exploit and reporter agents, because Sonnet 5.5's safety filter declined
  their requests in a live run. A run costs more than before.

### Fixed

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
