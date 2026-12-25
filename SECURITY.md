# Security & responsible use

Nemesis is an **authorized-testing** framework. It is intended only for use
against systems you own or have explicit, written permission to test
(penetration tests, red-team engagements, CTFs, lab environments, security
research).

## Built-in controls

- **Operator-approved Rules of Engagement** (`roe.yaml`) are required for any run.
- **Default-deny scope gate**: actions against targets not explicitly in scope
  are refused and logged.
- **Active exploitation is off by default** and only enabled when the RoE sets
  `allow_exploitation: true`.
- **Dry-run mode** validates and logs the full plan without executing anything.
- **Isolated sandbox**: tooling runs in a disposable container, not on the host.
- **Egress firewall**: the sandbox can reach only the addresses of the current
  command's in-scope targets, and nothing between commands.

These controls reduce risk but do not transfer legal responsibility. The
operator is accountable for ensuring every target is authorized.

## Reporting a vulnerability in Nemesis itself

If you find a security issue in the Nemesis codebase (for example, a way to
bypass the scope gate), please report it privately via a GitHub security
advisory on this repository rather than opening a public issue. Include steps to
reproduce. We aim to acknowledge reports within a few business days.

## What Nemesis is not

Nemesis does not ship exploit payloads, malware, or detection-evasion tooling,
and it has no switch to bypass scope or the Rules of Engagement.
