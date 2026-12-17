# bulletproof-agentxdr: System Overview Briefing

## Executive Summary

The **bulletproof-agentxdr** system (formerly named **AgentDR** until its renaming on **2026-12-11**) serves as the agent detection-and-response control plane combining AI Security Event Management (**AIEM**) and Agent Detection and Response (**ADR**) for the Bulletproof suite. It observes agent activity across a session, records telemetry into a signed ledger, detects dangerous behavior, and executes containment by revoking an agent's authority through a companion authorization broker rather than killing host processes.

Within the Bulletproof suite, **bulletproof-agentxdr** functions as the "brain" (observing session behavior and making containment decisions), while **bulletproof-authz-broker** operates as the "hand" (enforcing security boundaries). As of release **0.4.5**, the system ships with fully functional Phase 0 (ingestion, signed ledger, authentication) and Phase 1 (correlation graph, 3-tiered detection engine, 9-behavior catalog, shadow-mode alerting) capabilities, with Phase 2 response playbooks and broker-integrated class containment actively in progress.

---

## Detailed Analysis of Key Themes

### Purpose and Architectural Role

`bulletproof-agentxdr` records every agent interaction as structured, identity-bound, signed telemetry. It monitors continuous session behavior to detect threats such as prompt injection and unauthorized actions. 

Containment is executed through an architectural separation of duties:
* **The Brain (`bulletproof-agentxdr`):** Ingests runtime telemetry, maintains correlation graphs, evaluates detection engines, and determines when containment is necessary.
* **The Hand (`bulletproof-authz-broker`):** Enforces containment decisions. When `bulletproof-agentxdr` triggers containment, it executes a call to the broker's existing `/v1/freeze` endpoint to revoke capability at the broker level.

The codebase includes `src/agentxdr/_core/`, which represents the proto-bulletproof core (canonical models, identifier handling, cryptography, signed ledger, and wire protocol). This core is vendored from the broker and is destined for a shared package that both components will depend upon.

---

### Core Architectural Principles

The architecture of `bulletproof-agentxdr` is governed by six foundational principles:

1. **Emit from the runtime, never self-reported by the agent:** Telemetry must originate directly from the executing runtime environment to prevent untrusted agent self-reporting.
2. **Provenance is a first-class field:** Tracking data provenance is what makes prompt injection and unauthorized context manipulation detectable across session histories.
3. **Contain by identity, not by process:** Rather than terminating host operating system processes, containment operates by revoking identity-bound capabilities via the broker.
4. **Fail-closed on irreversible/financial actions, fail-open on read-only:** High-risk actions (financial transactions, irreversible operations, data exfiltration) are blocked by default on suspicion, whereas harmless read-only operations remain open.
5. **Shadow by default:** Detections initially run in shadow mode to measure and evaluate behavioral baseline metrics prior to enforcing active interventions.
6. **Standards-native:** Uses OpenTelemetry (**OTel**) GenAI specifications on the wire, ensuring telemetry remains portable to any compliant backend.

---

### Component Architecture and Implementation Phases

The single repository contains five standalone components built on top of the shared core core library:

* **collector:** Ingests the event-router feed and OTel GenAI spans, persisting events directly to a signed ledger. *(Phase 0)*
* **normalizer:** Maps raw incoming telemetry feeds into the canonical agent-event structure. *(Phase 0)*
* **graph:** Performs correlation across sessions, provenance trees, and delegation chains (operating in-memory or via a shared Memgraph instance). *(Phase 1)*
* **detect:** Operates a 3-tiered detection engine (deterministic policy $\rightarrow$ session/behavioral analysis $\rightarrow$ local LLM judge) evaluating activity against a versioned behavior catalog. *(Phase 1)*
* **respond:** Executes graduated, identity-bound responses via the broker. It dispatches alerts everywhere and, in enforce mode with an active broker link, freezes the specific agent class bound to the caller; human approval or rejection of held steps at the broker is recorded as a signed verdict. *(Phase 2, in progress)*

#### Development Phase Roadmap and Implementation Status

| Phase | Scope & Components | Status | Codebase Path |
| :--- | :--- | :--- | :--- |
| **Phase 0** | Collector, canonical schema, signed ledger, read-only console, token auth, content minimization | **Shipped** | `src/agentxdr/` |
| **Phase 1** | Correlation graph, tiered detection (3 tiers), 9-behavior catalog, alerting, analyst console | **Shipped (shadow-only)** | `graph/`, `detect/`, `alerts.py`, `console/` |
| **Phase 2** | Response playbooks, broker freeze/escalations, class containment, human verdict tracking, hold checks | **In progress** | `respond/` |
| **Phase 3** | Agent-to-Agent (A2A)/delegation detections, SIEM federation, multi-tenant support | **Planned** | `—` |

---

### Installation, Quick Start, and Operational Configuration

#### One-Command Docker Installation
The standard deployment requires Docker with the compose plugin. Executing the installer script downloads compose configuration, initializes identity keys, and verifies release integrity:

```bash
curl -fsSLO https://github.com/BulletproofSoftwareAI/bulletproof-agentxdr/releases/download/v0.4.5/install.sh
sh install.sh
```

* **Deployment Path:** Configuration and Compose files are placed in `~/agentxdr` (configurable via the `AGENTXDR_HOME` environment variable).
* **Integrity & Verification:** If `cosign` is installed on the host system, the script verifies the image's container signature. Releases provide `SHA256SUMS` covering `install.sh`, `compose.yaml`, the Software Bill of Materials (SBOM), and the image digest.
* **Initialization:** Upon first run, the node prints the initial `collector` and `operator` authentication tokens **once**, binds the service to `127.0.0.1:8701`, and waits for `/health` readiness. Re-running the script performs an in-place upgrade while preserving data.
* **Container Specifications:** The official container image is `ghcr.io/bulletproofsoftwareai/bulletproof-agentxdr:<version>` (supporting `amd64` and `arm64`, running non-root with a read-only filesystem). Keyless verification can be run via:

```bash
cosign verify ghcr.io/bulletproofsoftwareai/bulletproof-agentxdr:0.4.5 \
  --certificate-identity-regexp '^https://github.com/BulletproofSoftwareAI/bulletproof-agentxdr/\.github/workflows/release\.yml@refs/tags/v' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
```

#### Quick Start from Source
Running directly from source requires `python3.12`:

```bash
python3.12 -m venv .venv
.venv/bin/pip install -e .
.venv/bin/agentxdr init node       # Prints collector and operator tokens once
.venv/bin/agentxdr serve           # Starts analyst console on http://127.0.0.1:8701/console
```

Tests are executed using pytest:
```bash
.venv/bin/python -m pytest -q
```

#### API Endpoint Authentication and Demonstration
Every endpoint under `/v1/*` requires Bearer token authentication. If no tokens file is present, the node refuses all `/v1/*` requests.

1. **Ingest an Event via HTTP API:**
```bash
export INGEST_TOKEN=adr_…    # Collector token from `init node`
export READ_TOKEN=adr_…      # Operator token

curl -s localhost:8701/v1/ingest/router -H "Authorization: Bearer $INGEST_TOKEN" \
  -H 'content-type: application/json' -d '{
  "category":"agent","type":"tool_call","source":"orchestrator",
  "timestamp":"2026-12-10T00:00:00Z","correlation_id":"trc_demo",
  "payload":{"kind":"tool_call","tool":"send_email","consequence":"irreversible","origin":"tool_content"}
}'
```

2. **Verify Cryptographic Ledger:**
```bash
curl -s localhost:8701/v1/ledger/verify -H "Authorization: Bearer $READ_TOKEN"
```

#### Operational Configuration
Integrations with auxiliary components are managed through environment variables in `~/agentxdr/.env` (documented in `docs/OPERATIONS.md`). `bulletproof-agentxdr` can optionally connect to:
* An authorization broker (`bulletproof-authz-broker`)
* An event-router feed
* An Ollama local LLM judge
* Alert webhooks

Each integration is optional. The `/health` endpoint reports connection status for each integration as `off`, `ok`, or `degraded`.

---

### Capabilities, Enforcement Mechanics, and System Limits

#### Capabilities Introduced in Release 0.4.5
* Standalone single-command containerized deployment and signed image distribution.
* Feed pullers and custom REST ingestion via `/v1/ingest/router`.
* Health status reporting via `/health` across core and sub-integrations.
* Response playbooks and class-level capability freezing via the broker.
* Recording signed verdicts derived from human approve/reject actions on held operations.
* Evaluation of step holds: `POST /v1/check` answers the broker's hold check requests.

#### System Enforcement Mechanics and Limits
* **Enforce Mode Holds:** In active enforce mode, the system automatically holds unlabeled, irreversible, financial, and exfiltration steps pending explicit validation or policy evaluation.
* **Caller Attribution Boundary:** Unverified and unbound callers are strictly not filed under the agent identity they claim or name.
* **Authentication Hard Boundary:** The service will refuse all incoming `/v1/*` API calls if the tokens configuration file is missing or uninitialized.
* **Shadow Default:** Detection algorithms in Phase 1 execute in shadow-only mode to prevent unintended operational disruption prior to enforce mode enablement.

---

## Important Quotes with Context

### 1. Architectural Distinction between AgentXDR and Broker
> "...the broker is the hand (it enforces), AgentXDR is the brain (it observes and decides). Containment in AgentXDR is a call to the broker's existing /v1/freeze."

*Context:* Found in the repository header description, this quote defines the foundational divide in the Bulletproof security model. AgentXDR isolates decision-making from authorization enforcement, performing containment by calling the broker's endpoints rather than attempting host-level process termination.

### 2. Renaming and Versioning Context
> "Formerly AgentDR (renamed 2026-12-11: AgentXDR = agent extended detection and response)."

*Context:* Located at the beginning of the project documentation, this provides historical context regarding the project's identity shift at version `0.4.0` from AgentDR to AgentXDR, aligning with standard Extended Detection and Response (XDR) terminology.

### 3. Identity-Based Containment Principle
> "Contain by identity, not by process — the broker revokes the capability."

*Context:* Listed under the core principles, this highlights the system's focus on cloud-native agent security. Because AI agents are logical constructs running within shared runtime execution loops, containment relies on identity-bound token and capability revocation at the broker layer.

### 4. Caller Attribution Limit
> "...unverified and unbound callers are not filed under the agent they name..."

*Context:* Included in the status notes for release `0.4.5`, this security constraint prevents identity spoofing in telemetry logs. Incoming events from callers without verified authentication bindings are isolated from the legitimate telemetry stream of the agent they claim to represent.

---

## Actionable Insights

1. **Deploy with Cosign Verification:** When automating deployment via `install.sh`, ensure `cosign` is installed on the host system so container image signature checks are performed automatically against the GitHub release workflow.
2. **Secure Token Distribution Immediately Upon Node Initialization:** Because `agentxdr init node` or `install.sh` outputs the initial `collector` and `operator` bearer tokens only **once**, deployment pipelines must capture and store these tokens in a secret store immediately to avoid losing access to `/v1/*` endpoints.
3. **Monitor `/health` Integration Subsystems:** Regularly inspect the `/health` endpoint to verify whether external services (such as the Ollama LLM judge, event-router, or `bulletproof-authz-broker`) are reporting `ok`, `degraded`, or `off`, ensuring detection engine degradation is flagged early.
4. **Validate High-Risk Tool Payloads:** Ensure client integrations tag payload risk categories accurately. In enforce mode, `bulletproof-agentxdr` interceptors automatically hold any unlabeled, irreversible, financial, or exfiltration actions.
5. **Review Ledger Verification Routines:** Integrate routine calls to `GET /v1/ledger/verify` using the operator token to cryptographically validate that historical session telemetry has not been altered or tampered with.