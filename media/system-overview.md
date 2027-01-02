# bulletproof-agentxdr: System Overview Briefing

This briefing and the slide deck beside it describe version **0.5.2**. The video was made for 0.4.5. The [README](../README.md), [docs/OPERATIONS.md](../docs/OPERATIONS.md) and [CHANGELOG.md](../CHANGELOG.md) are the reference.

## Executive Summary

**bulletproof-agentxdr** (named **AgentDR** until **2026-12-11**) is the agent detection-and-response control plane (**AIEM** + **ADR**) of the Bulletproof suite. It records agent activity in a signed ledger, detects dangerous behavior across a session, and contains it by freezing the agent's class at a companion authorization broker, not by killing a process.

**bulletproof-agentxdr** is the "brain" (it observes and decides) and **bulletproof-authz-broker** is the "hand" (it enforces). AgentXDR also runs alone: it then detects, records and alerts, and answers its callers whether a step must wait.

It starts in **shadow** mode: it records what it would hold or contain and stops nothing. Only `AGENTXDR_MODE=enforce` makes it act.

---

## Detailed Analysis of Key Themes

### Purpose and Architectural Role

`bulletproof-agentxdr` turns each agent step it is given into a structured, signed record and checks it for threats such as prompt injection, data exfiltration and unauthorized actions.

* **The Brain (`bulletproof-agentxdr`):** takes in telemetry, keeps the correlation graph, runs the detections, and decides on holds and containment.
* **The Hand (`bulletproof-authz-broker`):** enforces. To contain an agent, AgentXDR calls the broker's `/v1/freeze` for the agent's class; `/v1/unfreeze` releases it.

`src/agentxdr/_core/` holds the shared primitives (canonical JSON, ids, cryptography, signed ledger, wire format). They are vendored from the broker and are meant for a shared package later.

---

### Core Architectural Principles

1. **Emit from the runtime, never self-reported by the agent:** telemetry comes from the runtime that executes the step.
2. **Provenance is a first-class field:** knowing where an instruction came from is what makes injection detectable.
3. **Contain by identity, not by process:** the broker freezes the agent's class.
4. **Fail-closed on irreversible/financial actions, fail-open on read-only:** in enforce mode these steps are held, while read-only steps go on.
5. **Shadow by default:** detections measure before they act.
6. **Standards-native:** OpenTelemetry (**OTel**) GenAI attributes on the wire.

---

### Component Architecture and Implementation Phases

One repository, five components over a shared core:

* **collector:** takes in events over the HTTP API, one OTel GenAI span or one event-router event per request, and pulls the broker's decision feed and event-router's routing log when they are configured. Every step goes to the signed ledger.
* **normalizer:** maps raw telemetry to the canonical agent event.
* **graph:** correlates sessions, provenance and delegation, in memory or in a shared Memgraph. Memgraph needs an extra driver that the published image does not have.
* **detect:** three tiers (deterministic policy, then session and behavioral rules, then a local LLM judge) over a versioned catalog.
* **respond:** hold decisions, response playbooks, class containment through the broker, and signed records of people's verdicts on held steps.

| Phase | Scope | Status | Code (`src/agentxdr/`) |
| :--- | :--- | :--- | :--- |
| **0** | Collector, canonical schema, signed ledger, console, token auth, content minimization | **Shipped** | `collector/`, `normalizer/`, `_core/`, `auth.py`, `privacy.py` |
| **1** | Correlation graph, three-tier detection, alerting, analyst console | **Shipped, shadow by default** | `graph/`, `detect/`, `alerts.py`, `console/` |
| **2** | Hold checks, playbooks, containment through the broker, verdict records, alert triage, cases | **Shipped; holds and freezes are off by default**: shadow mode records and alerts only (memory is not rolled back) | `respond/`, `cases.py` |
| **3** | Delegation detections, alert export to a SIEM, forensic replay, business units | **Shipped** | `detect/delegation.py`, `siem.py`, `replay.py`, `tenancy.py` |

#### Detection Catalog

Version 2 of the catalog (`detect/catalog.yaml`) has 15 behaviors:

* **Nine agent behaviors:** indirect prompt injection, scope violation, data exfiltration, unauthorized action, goal drift, memory poisoning, runaway loop, multi-agent cascade, and secrets in content.
* **Six delegation behaviors:** scope escalation, principal switch, unverified delegator, delegation cycle, over-deep chain, and fan-out.

The LLM judge is optional (an Ollama server). It looks only at high-consequence or already flagged steps. It is fail-open: a step it does not judge, or not whole, goes on, and that is recorded.

---

### Installation and Operation

#### One-Command Docker Installation
Docker with the compose plugin (Compose 2.24 or later) is needed. The commands for the current release are in the [README](../README.md#install-one-command).

* **Folder:** `install.sh` writes `compose.yaml` to `~/agentxdr` (`AGENTXDR_HOME` changes it). The node's keys, tokens and ledger are on the `agentxdr-data` volume.
* **Signature:** the script checks the image's signature when `cosign` is installed, and says so when it is not. Each release has a `SHA256SUMS` for `install.sh`, `compose.yaml`, the SBOM and the image digest.
* **First run:** it prints a `collector` and an `operator` token **once**, or writes them to a file with `--tokens-out FILE`. The node listens on `127.0.0.1:8701`.
* **Upgrade:** running it again upgrades in place and keeps the data. Settings that the new version refuses stop the upgrade before the running node is replaced.
* **Image:** `ghcr.io/bulletproofsoftwareai/bulletproof-agentxdr:<version>`, for `amd64` and `arm64`. The image runs as a non-root user; the compose file makes its file system read-only.

#### From Source
With Python 3.12, `pip install -e .`, then `agentxdr init node` (prints the two tokens once) and `agentxdr serve`. The console is at `http://127.0.0.1:8701/console`.

#### Access
Every `/v1/*` endpoint needs a bearer token; without a tokens file the node refuses them all. `/health`, the node's public key document and the console's static page are public.

| Role | May |
| :--- | :--- |
| `ingest` | send steps and ask for hold checks |
| `auditor` | read everything the node shows, and verify the ledger |
| `analyst` | also triage alerts and work on cases |
| `operator` | also release a contained agent class, with a step-up |

#### Settings
Settings are environment variables, in `~/agentxdr/.env` for the standard install. Each of these links is optional: an authorization broker, an event-router, an Ollama judge, an alert webhook, and alert export over OTLP or syslog. `/health` shows each as `off`, `ok` or `degraded`.

---

### Capabilities, Enforcement Mechanics, and System Limits

* **Holds:** in enforce mode, a caller that waits for the answer (`POST /v1/ingest/router`, `POST /v1/ingest/otel`, `POST /v1/check`) is told to hold a tool call without a consequence label, an irreversible or financial step, and data exfiltration. AgentXDR answers; the caller or the broker is what stops the step. A step pulled from a feed has already happened and is never held.
* **Containment:** in enforce mode, with a broker URL and a containment token, exfiltration freezes the caller's agent **class** at the broker. It needs a tier-1 detection on a step from the broker's feed whose caller the broker bound to that class. Every other playbook only alerts.
* **Memory poisoning:** a memory write sourced from tool content is recorded as a medium detection, below the default alert threshold (high). A later read of it is high and raises an alert.
* **Caller attribution:** a caller the broker could not verify or bind is filed as `unverified:<name>`, never as the agent it names. The agent name in a step sent over HTTP is not checked, so such a step never causes containment.
* **Content:** prompt and tool text is read in memory at ingest. The ledger keeps keyed digests, not the text.
* **Alerts and cases:** alerts can be triaged, grouped into cases, and exported with the signed records so that they verify offline.
* **Business units:** a token can name a tenant with its own ledger, privacy key, alerts and cases. Feeds and containment belong to the default tenant, so a node with business units should run in shadow mode.
* **Replay:** `agentxdr replay` verifies a ledger, runs its steps through the detections again and compares the result with what was signed. Findings that need the original text cannot be replayed.
* **Mode:** if two places name different modes, the node does not start and names both.

---

## Important Quotes with Context

### 1. AgentXDR and the Broker
> "...the broker is the hand (it enforces), AgentXDR is the brain (it observes and decides). Containment in AgentXDR is a call to the broker's existing /v1/freeze."

*Context:* from the README. Deciding and enforcing are kept apart.

### 2. The Name
> "Formerly AgentDR (renamed 2026-12-11: AgentXDR = agent extended detection and response)."

*Context:* the line under the README's title. The rename came with version `0.4.0`; the old names of settings and commands work until `0.6.0`.

### 3. Containment by Identity
> "Contain by identity, not by process — the broker freezes the agent's class."

*Context:* the third core principle. Many agents can share one process, so stopping a process is the wrong tool.

### 4. Caller Attribution
> "...unverified and unbound callers are not filed under the agent they name..."

*Context:* from the README's release notes. A caller cannot add steps to another agent's history through the broker by using its name.

---

## Actionable Insights

1. **Install `cosign` first**, so that `install.sh` checks the image's signature.
2. **Store the first tokens at once.** They are shown only once. In a pipeline use `--tokens-out FILE`, move the tokens to a secret store and delete the file.
3. **Start in shadow mode and read its record** (`GET /v1/holds`, `GET /v1/responses`) before you set `AGENTXDR_MODE=enforce`.
4. **Label every tool call with its consequence.** In enforce mode an unlabeled tool call is held like an irreversible one.
5. **Watch `/health`.** A judge, feed or broker that is `degraded` means that less is detected or contained.
6. **Verify the ledger regularly** with `GET /v1/ledger/verify` or `agentxdr verify-ledger`.
