# bulletproof-agentxdr

Formerly AgentDR (renamed 2026-12-11: AgentXDR = agent extended detection and response).

![bulletproof-agentxdr — overview](docs/media/infographic.png)

> 📺 **Media:** a generated slide deck, explainer video, and briefing document live in
> [`media/`](media/).

The agent detection-and-response control plane (AIEM + ADR) for the Bulletproof
suite — it records every agent interaction as structured, identity-bound,
signed telemetry, detects dangerous behavior across a session, and contains it
by revoking the agent's authority at the broker, not by killing a process.

Sibling to `bulletproof-authz-broker`: the broker is the *hand* (it enforces),
AgentXDR is the *brain* (it observes and decides). Containment in AgentXDR is a
call to the broker's existing `/v1/freeze`.

## Shape

One repo, five components, each a standalone package over a shared core:

- **collector** — ingest the event-router feed and OTel GenAI spans; persist to a signed ledger. *(Phase 0)*
- **normalizer** — map raw telemetry to the canonical agent-event. *(Phase 0)*
- **graph** — session, provenance and delegation correlation (in-memory, or shared Memgraph). *(Phase 1)*
- **detect** — tiered engine: deterministic policy → session/behavioral → local LLM judge, over a versioned catalog. *(Phase 1)*
- **respond** — graduated, identity-bound response via the broker: playbooks alert
  everywhere and, in enforce mode with a broker link, freeze the agent class the broker bound the caller to;
  with a memory link, roll back the memory ids a poisoned write names (undo from the console);
  a person's approve or reject of a held step at the broker is recorded as a signed verdict. *(Phase 2, in progress)*

`src/agentxdr/_core/` is the proto-`bulletproof-core`: `canonical`, `ids`,
`crypto`, `ledger`, `wire` — vendored from the broker, destined for a shared
package both components depend on.

## Core principles

1. Emit from the runtime, never self-reported by the agent.
2. Provenance is a first-class field — it is what makes injection detectable.
3. Contain by identity, not by process — the broker revokes the capability.
4. Fail-closed on irreversible/financial actions, fail-open on read-only.
5. Shadow by default — detections measure before they act.
6. Standards-native — OTel GenAI on the wire, portable to any backend.

## Install (one command)

AgentXDR installs and runs on its own; it needs only Docker with the compose plugin.

```bash
curl -fsSLO https://github.com/BulletproofSoftwareAI/bulletproof-agentxdr/releases/download/v0.4.9/install.sh
sh install.sh
```

The script puts `compose.yaml` in `~/agentxdr` (`AGENTXDR_HOME` to change it), checks the
image's cosign signature when cosign is installed, initializes the node and prints the
first `collector` and `operator` tokens **once**, starts it on `127.0.0.1:8701`, and waits
for `/health`. With `--tokens-out FILE` it writes those tokens to `FILE` (mode 0600, which
must not exist yet) instead of printing them, and prints only where they are; use it when the
output goes to a log. Re-running it upgrades in place and keeps the data. Each release also
carries `SHA256SUMS` for `install.sh`, `compose.yaml`, the SBOM and the image digest.

The image is `ghcr.io/bulletproofsoftwareai/bulletproof-agentxdr:<version>` (amd64 and
arm64, non-root, read-only), signed keyless by this repo's release workflow:

```bash
cosign verify ghcr.io/bulletproofsoftwareai/bulletproof-agentxdr:0.4.9 \
  --certificate-identity-regexp '^https://github.com/BulletproofSoftwareAI/bulletproof-agentxdr/\.github/workflows/release\.yml@refs/tags/v' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
```

Alone, AgentXDR ingests over its own API. Point it at a broker, event-router, an Ollama
judge or an alert webhook in `~/agentxdr/.env` (see [docs/OPERATIONS.md](docs/OPERATIONS.md));
each is optional, and `/health` reports it as `off`, `ok` or `degraded`.

## Quick start (from source)

```bash
python3.12 -m venv .venv
.venv/bin/pip install -e .
.venv/bin/agentxdr init node       # prints a `collector` and an `operator` token, once
.venv/bin/agentxdr serve           # analyst console: http://127.0.0.1:8701/console (paste the operator token)
```

Every `/v1/*` endpoint needs a bearer token; with no tokens file the node
refuses all of them. Ingest one event:

```bash
export INGEST_TOKEN=adr_…    # the collector token from `init node`
export READ_TOKEN=adr_…      # the operator token
curl -s localhost:8701/v1/ingest/router -H "Authorization: Bearer $INGEST_TOKEN" \
  -H 'content-type: application/json' -d '{
  "category":"agent","type":"tool_call","source":"orchestrator",
  "timestamp":"2026-12-10T00:00:00Z","correlation_id":"trc_demo",
  "payload":{"kind":"tool_call","tool":"send_email","consequence":"irreversible","origin":"tool_content"}
}'
curl -s localhost:8701/v1/ledger/verify -H "Authorization: Bearer $READ_TOKEN"
```

## Status

| Phase | What | Where |
| --- | --- | --- |
| 0 | Collector, canonical schema, signed ledger, read-only console, token auth, content minimization — **shipped** | `src/agentxdr/` |
| 1 | Correlation graph, tiered detection (3 tiers), 9-behavior catalog, alerting, analyst console — **shipped, shadow-only** | `graph/`, `detect/`, `alerts.py`, `console/` |
| 2 | Response via broker freeze/escalations, memory rollback through the memory bridge (unreleased) | `respond/` |
| 3 | A2A/delegation detections (six catalog rows, unreleased), SIEM federation (OTLP and syslog alert export, unreleased), forensic replay (`agentxdr replay`, unreleased), multi-tenant business units (per-tenant ledgers and planes, unreleased) | `detect/`, `siem.py`, `replay.py`, `tenancy.py` |

Released: **0.4.9** (phases 0 and 1, feed pullers, standalone install, signed image, health/v1; renamed from AgentDR in 0.4.0; unverified and unbound callers are not filed under the agent they name; enforce mode holds unlabeled, irreversible, financial and exfiltration steps, and `POST /v1/check` answers the broker's hold check; phase 2 so far: response playbooks, class containment through the broker, and people's verdicts on held steps; 0.4.6: `AGENTXDR_MODE` and every other setting in the standalone install now reach the container, and an unknown mode is refused; 0.4.7: the installer keeps the node's files on the data volume and never starts a new node over existing files; 0.4.8: the node refuses to start with its state off the data volume; 0.4.9: `install.sh --tokens-out FILE` writes new tokens to a 0600 file instead of printing them, and the installer and the node check the data volume more strictly) — see [CHANGELOG.md](CHANGELOG.md).

Design rationale and the full PRD: the AgentXDR PRD doc (see `docs/PRD.md`).

## Tests

```bash
.venv/bin/python -m pytest -q
```
