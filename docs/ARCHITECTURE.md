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
| `nemesis.tools.registry` | Metadata catalog of available tools, filtered by RoE. |
| `nemesis.agents.*` | Orchestrator + specialists (recon, exploit, post-exploit, reporter). |
| `nemesis.graph` | `Engine` (dependency-light driver) and `build_graph` (LangGraph). |
| `nemesis.cli` | Operator entry point with the scope-confirmation gate. |

## The RoE gate (safety core)

`RulesOfEngagement` is the heart of the framework:

- **Default-deny.** `is_target_in_scope` returns `True` only when a target
  explicitly matches an `in_scope` entry and matches no `out_of_scope` entry.
- **Exclusions win.** `out_of_scope` is checked first.
- **Match semantics.** A CIDR target must fit entirely inside an in-scope network
  and must not overlap an excluded one. Hostnames match by glob, and a URL is
  always judged by its host.
- **Immutable.** The dataclass is frozen for the duration of an engagement.

Every command flows through `Sandbox.check()`, which reads the same argument list
that is executed (there is no shell). Every argument counts as a target unless it
is a plain flag or the value of an option listed in `VALUE_OPTIONS`
(`tools/sandbox.py`). Anything the gate cannot interpret is refused, and there is
no "run anyway" path. A custom tool whose options take plain values needs an
entry in that table.

The gate checks what a command names, not where its packets go. HTTP redirects,
DNS answers, and a hostname that resolves to an excluded IP are outside its view,
so restrict the sandbox's network egress to the approved scope as well.

## Agents

Each agent subclasses `agents.base.Agent` and implements `act(state) -> dict`.
The return dict is merged into `EngagementState` using list/dict reducers (same
semantics as LangGraph's annotated reducers), so findings, commands, and
messages accumulate across the run.

- **Orchestrator** — owns the objective and routes to the next specialist via a
  pluggable **planner** (see below), under a hard step cap that bounds every run.
- **Recon** — enumerates concrete in-scope hosts/CIDRs; never needs exploitation
  authorization. Seeds `context` for later agents.
- **Exploit** — inert unless `allow_exploitation` is true; otherwise it only
  reports candidate issues for operator review.
- **Post-exploit** — reasons about demonstrated impact; does not pivot or persist
  autonomously.
- **Reporter** — renders findings + the full command audit log into `report.md`.

## Planning (routing strategy)

The orchestrator delegates "what runs next" to a `planner.Planner`
(`config.planner` / `--planner`):

- **`sequential`** (default) — deterministic pipeline: recon → exploit →
  post-exploit → report. Predictable and fully auditable.
- **`model`** — an LLM chooses the next phase from the phases not yet completed,
  and may finish early (e.g. go straight to reporting when nothing is
  exploitable, or when exploitation is not authorized). This is the autonomous
  decision.

Model planning is kept safe by construction:

- The planner only **routes**; it never executes. All actions still run through
  the specialists and the RoE-gated sandbox.
- Each phase runs **at most once**, so the graph always terminates.
- Any invalid/unparseable model output **falls back** to the deterministic
  choice, so a misbehaving model can neither route out of bounds nor stall.
- The orchestrator's **step cap** applies regardless of planner.

## Execution model

- Commands run via `docker exec`, without a shell, into the `nemesis-sandbox` container defined in
  `docker/docker-compose.yml`, on an isolated bridge network.
- The container is disposable and runs as a non-root user.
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

## Extending Nemesis

- **Add a tool:** register a `Tool` in `tools.registry` (or load a YAML catalog).
  Execution still goes through the sandbox gate — no agent code changes.
- **Add an agent:** subclass `Agent`, give it a `role`/`phase` and a system
  prompt, and wire it into `graph._make_agents` and the orchestrator pipeline.
- **Add a provider:** set the model string in `config.MODEL_PROFILES`; LiteLLM
  handles the rest.

## Roadmap

- **Model-driven planner.** _(initial version shipped — `--planner model`)_ A
  richer loop could let the planner choose individual tools/targets iteratively,
  still bounded by the RoE gate and step cap.
- **YAML tool catalog** with per-tool intrusiveness levels mapped to
  `max_intrusiveness`.
- **Attack-chain graph** (Neo4j) to persist and visualize how findings connect.
- **MCP server** so other agents/IDEs can drive Nemesis within the same RoE.
- **Blue/verify loop** — feed findings to a defensive check that confirms a fix.

## Non-goals

- No bundled exploit payloads, malware, or detection-evasion tooling. Nemesis
  orchestrates standard, widely-available utilities inside an authorized scope;
  it is not a weaponization kit.
- No "bypass scope" or "ignore RoE" switch. The gate is the point.
