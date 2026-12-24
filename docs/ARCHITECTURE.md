# Architecture

Telemetry flows up from the agents into the plane; the plane's verdict flows
back to the broker, which contains the agent by revoking its capability.

```
agents/frameworks ──signed telemetry──▶ collector ─▶ normalizer ─▶ ledger
                                                         │
                                            graph ◀──────┤
                                            detect ◀─────┘──▶ alerts
                                            respond ──freeze/escalate──▶ broker
```

- **collector** — HTTP ingest (`/v1/ingest/*`) and, integrated, background
  pullers for the broker's decision feed (`/v1/feed?after_seq=`) and
  event-router's routing log (`/events?after_id=`), each resuming from a cursor
  in `feeds.json`. Minimizes content (keyed digests) before anything is signed.
  Every path into the ledger goes through one ingest, one event at a time.
- **normalizer** — OTel GenAI spans and event-router events → `AgentEvent`,
  including the suite's `bulletproof.*` fields: identity and delegation
  (`delegated_by`), provenance, consequence, sink trust, data sensitivity and
  the agent/model fingerprint.
- **ledger** — signed, hash-chained, append-only (`_core/ledger.py`).
- **tenants** — one plane (ledger, privacy key, graph, engine, alerts, cases) per
  business unit, picked from the caller's token by the `scoped()` dependency every
  `/v1` route takes; the default tenant's plane is the single-tenant node and holds the
  node-wide links (`server.Tenants`, `tenancy.py`; C3.3).
- **graph** — session, provenance and delegation correlation behind one
  `GraphStore` interface: in-memory by default, shared Memgraph when
  `AGENTXDR_MEMGRAPH_URI` is set. Holds ids, step keys and digests only.
- **detect** — the tiered engine, driven by the versioned `detect/catalog.yaml`
  (the PRD's nine behaviors, and six A2A delegation-graph rules from catalog
  version 2). Shadow by default.
- **alerts** — detections at or above a threshold become signed `alert`
  records, `GET /v1/alerts`, and an optional event-router-shaped webhook.
- **respond** — the hold rule (DEC-07), and graduated playbooks (`respond/playbooks.yaml`):
  alert everywhere, contain by freezing the caller's agent class at the broker
  (`/v1/freeze`, released by `/v1/unfreeze`) only in enforce mode with a broker
  link, and only on tier-1 evidence about a step the broker verified. Every fired playbook is a signed `response` record.
  Step-up: a held step is the broker's escalation; the person's approve or reject is
  read from the broker feed and signed here as a `verdict` record, linked to the
  `check` and `hold` it answers (`respond/verdicts.py`).

## Detection tiers

| Tier | Runs on | Detections |
| --- | --- | --- |
| 1 Deterministic policy | every event | indirect injection by provenance, scope violation, excessive agency, exfiltration (untrusted sink × sensitive data), credential patterns, delegator the broker could not verify |
| 2 Session + behavioral | every event, against the graph | runaway loop (repeated step, call rate per fingerprint), memory poisoning (tool-sourced write, later recall — matched on digests), multi-agent cascade (consequential step downstream of a flagged agent), five delegation rules (scope escalation, principal switch, cycle, depth, fan-out) |
| 3 Local LLM judge | only high-consequence or already-flagged steps | injected instruction, goal drift vs the session objective, exfiltration, credential exposure |

The judge's injected-instruction and goal-drift verdicts are dropped on steps
whose origin is `user`: a user's own instruction is not an injection, and a
user redirecting the session is not drift. When the origin is `tool_content`,
or missing or unknown, the verdict stands (fail closed). Each step reports a
signal once: when several tiers raise the same signal, the record keeps the
highest severity and confidence, every note, and lists the tiers in `tiers`
(for example `[1, 3]`). `tier` is the lowest of them.

## The plaintext boundary

Plaintext content exists only in memory during one ingest call. The
collector signs a minimized copy; the engine reads plaintext for credential
patterns and, on risky steps, hands it to the judge (Ollama, local). The
session objective used for goal drift is held in a bounded in-memory map with
a TTL. Detections carry fixed notes, catalog ids, enum reasons, ids, pattern
names and integer confidences — never content. The judge's reply must parse as
an enum-only JSON verdict; anything else is "no verdict", never a finding.

## The shared core

`_core/` is the proto-`bulletproof-core`. Contract layer (strict semver when
extracted): `canonical`, `wire`, the ledger record format. SDK layer (looser):
`crypto`, `ledger`, `ids`. The broker and AgentXDR both depend on it; neither
depends on the other's internals.
