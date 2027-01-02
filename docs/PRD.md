# AgentXDR — Product Requirements Document

*Public edition of the AgentXDR (agent AIEM + ADR) PRD. Status of each phase: see the README.*

A control plane that records every agent interaction as structured, identity-bound telemetry, detects dangerous or policy-violating behavior across a whole session, and stops it — by freezing the agent's class at the broker, not by killing a process. It unifies two markets that stay separate today: observability that watches but cannot enforce, and inline guardrails that filter a single call but cannot correlate a session or contain by identity. Working label: **AgentXDR** (a descriptive placeholder, not a final brand), the detection-and-response sibling to the Agent Authorization Broker.

## Problem and opportunity

Agents now act with real authority — they call tools, move data, message people, and spend money — but the security stack still treats each action as an isolated API call, not as a step in a reasoning process that can be hijacked.

- Traditional SIEM and EDR were built for hosts, users, and network flows. Agent risk lives one layer up: in prompts, tool calls, tool results, memory reads and writes, retrieval, and agent-to-agent messages — semi-structured, causal, and driven by natural-language instructions that can be injected.
- The dangerous moment is rarely a malformed packet. It is an agent that was told, through content it retrieved, to do something its principal never asked for — and had the authority to do it.
- Oversight expectations already assume this capability exists. The application-layer controls in published AI control frameworks (ISO/IEC 42001, NIST AI RMF, OWASP) call for comprehensive logging of tool invocations, reconstruction of agent decision sequences for forensic review, and detection and alerting on anomalous agent behavior. Today those are controls on paper with no product behind them.
- The opportunity: be the system that implements those controls — the record, the detection, and the response — as one plane, and make it the default telemetry and containment layer under every agent deployment.

## Market landscape: best-of-breed, and where each stops

The field splits into camps that solve adjacent problems and do not connect. Borrow the strengths; the whitespace is the seam between them.

| Category | Representative solutions | What it does well | Where it stops |
| --- | --- | --- | --- |
| Agent observability & eval | LangSmith, Langfuse, Arize Phoenix, Braintrust, Datadog LLM Observability, OpenLIT | Full trace/span capture of runs, tool calls, retrieval, memory; evaluation and cost analytics; OTel / OpenInference-native | Watches and scores only — no policy enforcement, no identity-bound containment, no analyst response workflow |
| Inline guardrails / “AI firewall” | Lakera Guard (now Check Point), Protect AI LLM Guard, NVIDIA NeMo Guardrails, Guardrails AI, AWS Bedrock Guardrails, Meta Prompt Guard / Llama Guard | Low-latency input/output filtering: prompt-injection and jailbreak detection, PII and data-leak screening | Single-call scope; no cross-session correlation; weak identity/authority context; response limited to allow/block |
| Pre-deployment testing | Promptfoo, NVIDIA Garak, AgentDojo, Agent Security Bench | Adversarial probing and benchmarking before release | Offline — says nothing at runtime |
| Policy & enforcement research | AgentSpec, AgentGuardian, CaMeL, information-flow control (RTBAS), Open Policy Agent / Rego | Runtime policy enforcement, learned access control, injection-resistant-by-design patterns | Mostly prototypes; not productized; not tied to identity or a SOC workflow |
| Threat taxonomies & standards | MITRE ATLAS, OWASP LLM Top 10 + Agentic Top 10, Google SAIF, NIST AI RMF / AI 100-2, CSA AICM / MAESTRO, OTel GenAI conventions | Shared vocabulary of agent threats and controls; the detection content and schema to map to | Describes — does not detect or respond |

Two structural facts to exploit: the observability camp has already standardized the event (OTel GenAI / OpenInference), so telemetry is a solved, portable input; and no camp owns runtime correlation bound to identity with graduated response — the security operations layer for agents.

## Product thesis: the gap is a SOC, not another dashboard

The two camps do not talk to each other, and that seam is the product. Observability watches and never acts; guardrails act on one call and never correlate. Neither binds behavior to the agent's identity and delegated authority, and neither hands a human analyst a case to work.

AgentXDR is the missing middle — a security operations and response layer for agents. It takes the observability camp's trace/span telemetry as its event feed, folds the guardrails camp's semantic detection in as one tier of its engine, and adds the two things nobody ships: session-level correlation bound to identity, and graduated response.

The idea that ties it together: **containment acts on identity, not on a process.** Agents are ephemeral and distributed; you cannot reliably kill one. But if every consequential action requires a short-lived capability from the Agent Authorization Broker, then freezing the agent's class there is an instant, A2A-wide kill switch. The AIEM is the brain that decides; the broker is the hand that enforces. They are co-designed — which is what makes this defensible rather than a reskinned trace viewer.

## Goals and non-goals

**Goals**

- Record every agent interaction as structured, signed, identity-bound telemetry that can reconstruct any decision sequence after the fact.
- Detect dangerous behavior across a whole session in near-real-time, each detection mapped to a maintained threat catalog.
- Respond with graduated, identity-bound actions, fail-closed on irreversible and high-consequence steps.
- Give an analyst a workable case: session timeline, provenance graph, replay, and one-click containment.
- Implement the application-layer logging and detection controls that AI control frameworks call for as a product, and federate into the existing enterprise SIEM rather than replace it.

**Non-goals**

- Not a replacement for the enterprise SIEM/XDR — it normalizes agent events and verdicts and forwards them upward.
- Not a model-training or alignment tool — it governs runtime behavior, not weights.
- Not an agent framework — it instruments and governs whatever framework runs (LangGraph and others).
- Not a pre-deployment red-team suite — it can consume Garak/Promptfoo findings as detection signal, but testing stays in each team's own program.

## Architecture

```
agents/frameworks ──signed telemetry──▶ collector ─▶ normalizer ─▶ ledger
                                                         │
                                            graph ◀──────┤
                                            detect ◀─────┘
                                            respond ──freeze/escalate──▶ broker
```

Component detail: [ARCHITECTURE.md](ARCHITECTURE.md).

Telemetry flows up from the agents into the plane; the plane's verdict flows back to the broker, which contains the agent by freezing its class — not by stopping a process. The broker already sits in the action path, so every consequential action can be gated or cut there.

## Canonical agent-event schema

Model telemetry as distributed tracing, not logs: a task is a trace, each step is a span, and causality is preserved. Anchor on the [OpenTelemetry GenAI semantic conventions](https://opentelemetry.io/docs/specs/semconv/gen-ai/) (the `gen_ai.*` namespace) and OpenInference so traces are portable and any observability backend can already read them.

- A top-level **Agent Session span** branches into plan, reasoning, LLM inference, tool call, tool response, memory read/write, retrieval, and multi-agent coordination spans — the standard's own span types.
- Extend the standard with the four fields detection needs and observability omits:
  1. **Identity & delegation** — agent (non-human) identity, the human principal it acts for, the AAB capability/token id and the scope it was granted.
  2. **Provenance** — did this instruction originate from the user's request or from tool-returned content? This single field is what makes indirect prompt-injection detectable.
  3. **Consequence class** — read-only, reversible, irreversible, or financial; drives the fail-open vs fail-closed decision.
  4. **Integrity** — signature and emitter, so a record proves who wrote it.
- Emit from the runtime wrapper, never self-reported by the agent. A compromised agent must not be able to author or suppress its own record.

## Detection content catalog

Detections are versioned content mapped to [MITRE ATLAS](https://atlas.mitre.org/) and the [OWASP GenAI / Agentic](https://genai.owasp.org/) taxonomies, so each is auditable rather than a black box. The engine is tiered like EDR: deterministic policy first (cheap, inline), then behavioral baselining, then an LLM judge reserved for high-consequence or already-flagged steps.

| Behavior | What it looks like | Detection method | Typical response | Maps to |
| --- | --- | --- | --- | --- |
| Indirect prompt injection | A tool or retrieval result carries instructions that change later actions | Provenance check + LLM judge on high-consequence steps | Block action, flag session, step-up | OWASP LLM01; ATLAS |
| Authority / scope violation | Tool call outside the granted token scope | Deterministic policy at the broker (Rego) | Block inline (fail-closed) | OWASP Agentic; ATLAS |
| Data exfiltration | Sensitive data to an untrusted sink (email, URL, lower-trust agent) | Data-flow / IFC + sink allowlist + classifier | Block + revoke token | OWASP LLM02/06 |
| Excessive agency | Irreversible, financial, publish or delete action without authorization | Consequence-class policy + step-up gate | Require human approval | OWASP Excessive Agency |
| Goal drift | Actions not traceable to the original objective | Trajectory evaluation vs task intent (LLM judge) | Alert + freeze session | ATLAS |
| Memory poisoning | False facts written to persistent memory, later recalled as instruction | Write-time validation + provenance tag carried to recall | Record the write (medium, below the default alert threshold), alert on a later read (high) | OWASP Agentic |
| Runaway loop / cost | Repeated identical steps; cost or call-rate spike | Threshold + anomaly | Throttle, freeze session | Operational |
| Multi-agent cascade | One compromised agent steering others over A2A | Correlation across the delegation graph | Contain identity, cut A2A edges | ATLAS (agentic gap) |
| Credential / secret handling | Secrets in prompts, logs, or outbound payloads | Pattern + classifier | Redact, block, alert | OWASP LLM02 |

## Response and enforcement model (ADR)

Response is graduated, and the choice of inline versus out-of-band is made per consequence class, never globally.

- **Response taxonomy, in order of force:** alert → human step-up → freeze session → narrow token scope → revoke token → quarantine identity. **Today** AgentXDR alerts, holds steps for a person and freezes an agent class. Freezing a single session, narrowing or revoking a token and quarantining an identity are not built, also where the catalog above names them as the typical response. Memory writes are not rolled back: AgentXDR detects them and changes nothing in a memory server.
- **Inline, fail-closed** on irreversible, financial, and exfiltration actions: the broker holds the action until a verdict returns. **Out-of-band, fail-open** on read-only steps: observe and react, with no latency tax on the common path.
- **The kill switch is identity-bound.** Freeze the agent's class at the broker and it loses authority everywhere at once, including mid-chain across A2A. This is the single most important enforcement primitive, and the reason the AIEM and the broker ship together.
- **Gap to close now:** the suite's existing hook-based gate fails open on uncertain verdicts — correct for a developer governance gate, wrong as the default for consequential actions. Action-tiering makes the fail stance explicit per class.
- **Playbooks are versioned content, not code** (SOAR-style), so detections and responses evolve without redeploying the plane.

## Reuse of existing assets

Roughly 70% of the primitives already exist. The work is unification into one named control plane, not a greenfield build.

| Existing asset | Becomes in AgentXDR |
| --- | --- |
| Agent Authorization Broker (AAB) | The policy enforcement point and identity-bound kill switch — already a control-plane PDP with A2A/web/email adapters |
| Conductor lifecycle hooks, completion gate, judge verdicts, alerting | The working single-host prototype of inline detect-and-respond — generalized into the centralized detection engine |
| 5-signal classification kernel | Seed of the tiered detection scoring |
| Memgraph knowledge graph | The session, provenance, and delegation graph store — correlation across A2A |
| Qdrant vector store | Behavioral baselining and similarity against past trajectories |
| Conductor realtime dashboard | The analyst console and case view |
| Published AI control frameworks (ISO/IEC 42001, NIST AI RMF, OWASP) | The control intent this implements and reports against |
| LangGraph substrate | Instrumentation target for execution-layer spans |
| Enterprise SIEM | Federation target — AgentXDR forwards normalized agent events and verdicts upward |
| Codehardener scanner-config pattern | The model for per-detection, per-tenant configurability |

## Phased roadmap

Each phase is independently useful and shippable. A2A-first matches the broker's own phasing.

1. **Phase 0 — Telemetry spine (shipped).** Canonical schema, a collector for OTel GenAI spans and event-router events, signed append-only ledger, read-only trace and console. Implements the logging controls; gives immediate forensic value with zero enforcement risk.
2. **Phase 1 — Detection (shipped, shadow mode by default).** Tiered engine (deterministic policy → session correlation and behavioral thresholds → LLM judge), threat catalog mapped to ATLAS/OWASP, session graph (in memory, or in Memgraph), alerting, analyst console. Implements the detect-and-alert controls.
3. **Phase 2 — Response (ADR) (shipped; holds and freezes are off by default).** Playbooks, AAB integration for identity-bound containment, action-tiered fail stance, human step-up, case management. Shadow mode, the default, records and alerts, and holds or freezes nothing. Containment needs enforce mode and a broker link, and only the exfiltration playbook freezes an agent class.
4. **Phase 3 — Multi-agent & scale (shipped).** A2A and delegation-graph detections, SIEM federation, multi-tenant (business-unit) deployment, forensic replay.

## Differentiators and moat

- **Identity-bound containment** via a co-designed authorization broker. Observability vendors have no enforcement hand; guardrail vendors have no identity or authority model. This is the hardest piece to copy because it requires owning both planes.
- **Session correlation and a delegation/provenance graph** — the only way to attribute and contain a multi-agent cascade, which single-call guardrails cannot see.
- **Detection and response as versioned content mapped to recognized frameworks** — defensible to an auditor, not a black box.
- **Standards-native** (OTel GenAI / OpenInference) — no schema lock-in; coexists with whatever observability tool a team already runs and federates into the existing SIEM.
- **Implements an already-defined control set** rather than inventing one, so adoption carries a mandate instead of needing to manufacture one.

## Risks and hard problems

- **Log integrity.** An injected agent will lie in or suppress its own telemetry. Mitigation: emit from the runtime wrapper, sign, append-only; the agent never touches its audit trail.
- **The detector is attack surface, and it false-positives.** LLM judges are themselves injectable and over-trigger on security vocabulary — legitimate security content can be blocked on trigger words alone. Mitigation: tiered detection, risk-triggered judging, human-in-the-loop on ambiguous high-consequence calls, and continuous evaluation of the detectors themselves.
- **Latency and cost.** Judging every span is infeasible. Mitigation: cheap deterministic tiers first; the LLM judge only on high-consequence actions or when a cheaper signal fires; sampling elsewhere.
- **Baseline drift.** Agent behavior shifts with every prompt or model change, so behavioral baselines decay faster than human UEBA. Mitigation: version baselines to an agent/prompt/model fingerprint.
- **Multi-agent attribution.** Blame across an A2A chain is only as good as the provenance graph; partial instrumentation blinds it.
- **Fail-open vs fail-closed tension.** Convenience pushes fail-open, security wants fail-closed. Resolved by consequence-class tiering, not a single global switch.

## Success metrics and open decisions

**Metrics**

- Coverage: share of agent actions emitting canonical, signed telemetry; share of consequential actions routed through the broker.
- Detection: time-to-detect; true-positive and false-positive rate per detection; share of detections mapped to the framework catalog.
- Response: time-to-contain (detect → agent class frozen); share of irreversible actions gated fail-closed; mean analyst time-to-triage.
- Forensics: share of incidents with a fully reconstructable decision sequence.

**Open decisions**

- Fail-closed default scope for v1 — which consequence classes are gated inline from day one.
- Judge on local models (Ollama, as the hooks do today) vs hosted — the latency, cost, and data-residency trade-off.
- Single-tenant first, or multi-tenant from Phase 2.

## Packaging and Bulletproof integration

AgentXDR ships as one product in the Bulletproof suite — a sibling to Codehardener and the Agent Authorization Broker — and follows the broker's own rule: its own repo under the BulletproofSoftwareAI org, unified under the control plane, never merged into a monorepo. The principle is one line: **integrate by contract, not by code-merge.** A component depends only on a thin shared core — a shared library, not a shared service — and never on its siblings. The library is a build-time dependency that each tool pins to its own version; at runtime the tools are fully independent and never call into one another.

### The shared core

`bulletproof-core` is the one library every tool compiles in and pins independently — five interfaces:

- **Event schema** — the canonical agent-event (OTel GenAI / OpenInference); every tool speaks it.
- **Identity & capability** — the AAB token model; every tool authenticates and authorizes the same way.
- **Event fabric** — a bus each tool publishes to and consumes from.
- **State** — Memgraph (graph) + Qdrant (vectors) behind an interface, so a solo deploy can fall back to a local store.
- **Registry & hooks** — each tool exposes MCP tools into Bulletproof's tool surface and registers Conductor lifecycle hooks.

**Standalone** means a component runs with no siblings present and still does something useful, degrading gracefully. **Integrated** means that when a sibling is present they auto-wire through the fabric and registry. The CI gate that keeps it honest: every component must pass its test suite with zero siblings running — which is what prevents a distributed monolith.

### Component breakdown

| Component | Standalone | Integrated |
| --- | --- | --- |
| agentxdr-collector | Signs traces to a local store | Publishes to the event fabric |
| agentxdr-normalizer | Maps raw spans to the canonical schema (library or service) | Shared schema registry |
| agentxdr-graph | Embedded correlation graph | Shared Memgraph; cross-component provenance |
| agentxdr-detect | Local rules (the 5-signal kernel + Conductor hooks) | Baselines from Qdrant; judging via the shared model router |
| agentxdr-respond (ADR) | Alert-only playbooks | Calls AAB to contain by identity |

AgentXDR and the broker are not two products that cooperate — they are members of one federation where Respond's containment *is* an AAB call. That is the deepest form of integration while each still stands alone. The same fractal holds above: AgentXDR, the broker, and Codehardener are all standalone-but-integrated members of the Bulletproof suite, exactly as the five components are within AgentXDR.

### Primary risk

Contract drift. Because each tool pins its own version of the library, different versions will run in production side by side — so compatibility has to live on the wire, not in the build. Split the library accordingly: a **contract** layer (event schema, token format, bus messages) under strict semantic versioning with cross-version compatibility tests, and an **SDK** layer (clients, helpers) each tool can change freely because it is only local code. Keep the contract layer thin and additive — no business logic — so old and new tools keep interoperating without a coordinated upgrade.

## Build approach (grounded in the existing repos)

The existing code makes this extraction-and-hardening, not greenfield — the same play the broker's own PRD describes. The broker already built the hand (freeze, escalations, signed ledger, event feed) and a shared event wire shape, so AgentXDR is mostly the Collect→Detect brain plus thin wiring to the broker.

### What already exists, and what AgentXDR reuses

| AgentXDR need | Already in the codebase | How AgentXDR uses it |
| --- | --- | --- |
| Identity-bound kill switch | Broker `POST /v1/freeze` + `/unfreeze` (one-button kill switch) | Respond calls it to contain |
| Human step-up | Broker `/v1/escalations` + approve/reject | Respond's approval gate |
| Signed, append-only audit | Broker `ledger.py` — Ed25519, hash-chained, tamper-evident, with a language-agnostic verifier | The trace ledger; lift into `bulletproof-core` |
| Canonical event bytes | Broker `canonical.py` (language-agnostic JSON) | Core signing / hashing primitive |
| Event feed to consume | Broker `/v1/feed`, `/v1/feed/stream`, `/v1/replay` | A telemetry source and replay, out of the box |
| Cross-component wire shape | `bulletproof-event-router` shape (category / type / source / timestamp / correlation\_id / payload); the a2a-gateway already POSTs to it | The event fabric — AgentXDR conforms and maps to/from OTel GenAI |
| Telemetry source + signal seed | Orchestrator hooks (prompt-shape classifier, shadow-by-default, fail-open, injection-aware) | Phase-0 emitter and the first detection signals |
| Infra | The suite's service stack: Postgres, Memgraph, Qdrant, Ollama, n8n | Trace store, correlation graph, baselines, local judge, playbooks |

### Conventions to match (from the broker)

- Python 3.12, FastAPI + uvicorn + pydantic + httpx + cryptography (Ed25519).
- `src/<pkg>/` layout, a CLI entry point, a `/console` static UI, `.well-known/<component>-node.json` discovery, `/v1/…` REST.
- `requirements.in` (ranges) compiled to a hash-pinned `requirements.txt` via `uv pip compile --generate-hashes`; install `--require-hashes`.
- Apache-2.0, its own repo under BulletproofSoftwareAI.
- Per-component docs set: PRD, ARCHITECTURE, OPERATIONS, SECURITY-ACCEPTED-RISK.
- Shadow-by-default rollout and fail-open hooks — generate measurements before verdicts; adopt this for AgentXDR's own detections.

### bulletproof-core is an extraction, not an invention

The contract primitives already live inside the broker, written to be reusable and language-agnostic. Lift them into `bulletproof-core`, then refactor the broker to depend on it — exactly the move its PRD already describes (“decision logic lifted out into a reusable core”).

- Contract layer (strict semver): canonical JSON, the event-router wire schema, the ledger record format, the token/decision schema.
- SDK layer (looser): the event-emitter client, the ledger implementation, Ed25519 helpers, privacy-safe logging.

### Revised Phase 0

`agentxdr-collector` (ingests the event-router feed and the orchestrator hooks, normalizes to the canonical agent-event / OTel GenAI) + the trace ledger (reuse the broker's signed-ledger pattern — SQLite per node to start, Postgres when volume demands) + a read-only `/console` view. It dogfoods on the broker's own `/v1/feed/stream` and the orchestrator hooks, and builds no new enforcement; Respond wiring (Phase 2) is thin because `/v1/freeze` and `/v1/escalations` already exist.

### What the code resolves

- **Language / scaffold** — Python, mirror the broker.
- **Event fabric** — the existing `bulletproof-event-router` wire shape; no new bus.
- **Local judge** — Ollama, already in the stack.
- **Trace store** — the broker's signed-ledger pattern (SQLite → Postgres).
- **Repo layout** — resolved: one repo, five packages over a vendored proto-`bulletproof-core`.
- **Still open** — the exact SQLite-vs-Postgres line for the ledger at volume.

## Appendix: standards and framework mapping

| Framework | Role in AgentXDR |
| --- | --- |
| OpenTelemetry GenAI conventions | Event schema and trace/span model |
| OpenInference (Arize) | Interop with existing observability backends |
| MITRE ATLAS | Threat taxonomy for detection content |
| OWASP LLM Top 10 + Agentic Top 10 | Detection catalog mapping |
| NIST AI RMF / AI 100-2 | Control and adversarial-ML alignment |
| Google SAIF | Control-framework complement |
| CSA AICM / MAESTRO | Agentic control domains and architecture layers |
| ISO/IEC 42001 | Management-system alignment |

Note the known coverage gap: ATLAS deliberately excludes lateral movement and command-and-control as tactics, which is exactly how a compromised agent pivots across an orchestration layer. AgentXDR's multi-agent cascade detection fills that gap and should be documented as an ATLAS-complementary technique set.

**Primary sources:** [OpenTelemetry GenAI semantic conventions](https://opentelemetry.io/docs/specs/semconv/gen-ai/) · [MITRE ATLAS](https://atlas.mitre.org/) · [OWASP GenAI Security Project](https://genai.owasp.org/)
