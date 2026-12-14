# Operations

## Install

`sh install.sh` (README) runs the signed image with `compose.yaml`; the node's state is
the `agentxdr-data` volume. Settings are environment variables, set in `.env` beside
`compose.yaml`. Back up the volume; it holds the keys and the ledger.

## Health

`GET /health` is public and speaks the draft `health/v1` contract: `contract`, `name`,
`version`, `status` (`ok`, `degraded` or `down`) and `checks`, one per dependency, each
`{name, status, detail}`. It answers 200 unless `down` (503).

| Check | Required | Status |
| --- | --- | --- |
| `ledger` | yes | `ok` with the record count; `down` if it cannot be read |
| `judge` | no | `off` if not configured; `degraded` after a failed call (tier 3 is skipped until it answers) |
| `broker_feed`, `router_feed` | no | `off` if not configured; `degraded` with the error class and cursor after a failed pull |
| `alert_webhook` | no | `off` if not configured; `degraded` after a failed delivery |

The worst check wins, and `off` never lowers the status: AgentXDR alone is `ok`. Details
carry counts and error class names only, never URLs, tokens or content. `ok` and `mode`
are kept for older readers.

## Run

```bash
agentxdr init node     # node key, privacy key, ledger, and a first collector + operator token
agentxdr serve --host 0.0.0.0 --port 8701
```

`init node` writes, under the data dir: `node.key` (Ed25519 ledger signing
key), `privacy.key` (HMAC key for content digests), `ledger.db`, and
`tokens.yaml` (token hashes). All key files are created 0600; keep the data dir
out of version control and backups that leave the host.

Environment:

| Var | Default | Meaning |
| --- | --- | --- |
| `AGENTXDR_DATA_DIR` | `.agentxdr` | node key, privacy key, tokens + ledger location |
| `AGENTXDR_TOKENS_FILE` | `<data dir>/tokens.yaml` | this node's API tokens: `{tokens: [{name, sha256, roles}]}` |
| `AGENTXDR_MODE` | `shadow` | `shadow` records, `enforce` acts: inline ingests that must wait for a verdict come back `hold` (see [Holds](#holds)) |
| `AGENTXDR_BROKER_URL` | — | broker base URL; when set, its decision feed is pulled, and with a containment token playbooks can freeze agents there |
| `AGENTXDR_BROKER_TOKEN` | — | bearer token for the broker; the feed needs the `auditor` role |
| `AGENTXDR_BROKER_CONTAIN_TOKEN` | — (alert-only) | broker token with the `operator` role, used only for `/v1/freeze` and `/v1/unfreeze` (see [Response playbooks](#response-playbooks)) |
| `AGENTXDR_ROUTER_URL` | — | event-router base URL; when set, its routing log is pulled |
| `AGENTXDR_ROUTER_TOKEN` | — | event-router's token (its `EVENT_ROUTER_TOKEN`) |
| `AGENTXDR_FEED_INTERVAL_S` | `5` | seconds between pulls of each feed |
| `AGENTXDR_JUDGE_URL` | — (judge off) | Ollama base URL for the tier-3 judge, e.g. `http://127.0.0.1:11434` |
| `AGENTXDR_JUDGE_MODEL` | `llama3.2` | model the judge calls |
| `AGENTXDR_JUDGE_TIMEOUT_S` | `20` | seconds per judge call; on timeout the step is not judged (fail-open, counted) |
| `AGENTXDR_MEMGRAPH_URI` | — (in-memory) | Bolt URL of a shared Memgraph; needs `pip install 'bulletproof-agentxdr[memgraph]'` |
| `AGENTXDR_MEMGRAPH_USER` / `_PASSWORD` | — | Memgraph auth, if enabled |
| `AGENTXDR_ALERT_THRESHOLD` | `high` | lowest severity that becomes an alert: `low`, `medium`, `high` |
| `AGENTXDR_ALERT_WEBHOOK` | — | POST each alert here in the event-router wire shape |
| `AGENTXDR_ALERT_WEBHOOK_TOKEN` | — | bearer token for that webhook |

Until 0.5.0, each `AGENTXDR_*` variable that is unset falls back to its pre-0.4.0 `AGENTDR_*` name, and with `AGENTXDR_DATA_DIR` unset an existing `.agentdr` data dir is used when `.agentxdr` does not exist, so a node from before the rename keeps its keys, tokens and ledger.

## Detection

The catalog (`src/agentxdr/detect/catalog.yaml`) is versioned content: each
entry's severity, framework mapping, response hint and thresholds live there,
and every detection record carries the catalog version. `GET /v1/catalog`
shows the loaded catalog; `GET /v1/stats` shows the graph backend, judge model
and counters (`judged`, `judge_unavailable`, `judge_unparseable`, `alerts`,
`alerts_delivered`, `alerts_failed`, `alerts_dropped`). Watch
`judge_unavailable`: a down judge never blocks ingest, it only stops tier 3.

The judge sees plaintext in memory on high-consequence or already-flagged
steps only. Point it at a local model; a hosted endpoint would send prompt and
tool content off the host.

## Feeds

With `AGENTXDR_BROKER_URL` or `AGENTXDR_ROUTER_URL` set, `agentxdr serve` pulls
those feeds in the background and runs every step through the same ingest as
`POST /v1/ingest/*`:

- **Broker decisions** (`GET /v1/feed?after_seq=`): each `decision` record is a
  tool call by the agent instance it names, and one instance's decisions form a
  session. A tainted request counts as tool-content origin, an amount makes the
  step financial, and the resource classification is the data sensitivity.
  `control` and `observation` records are counted as ignored. When the broker
  recorded that the caller's claim did not hold (its identity proof did not
  verify, or verified but is not bound to the class it named: a `did:key` costs
  nothing to make), the step is filed under `unverified:<named instance>`, never
  under the agent it names, and adds nothing to that agent's baseline. This is
  the broker's own attribution rule. A bound identity denied only for its
  version keeps its instance but adds no class fingerprint.
- **event-router routing log** (`GET /events?after_id=`): each row's payload is
  read like a `POST /v1/ingest/router` body; the emitter is recorded as
  `event-router`.

The last ingested position of each feed is in `<data dir>/feeds.json`, written
after every page, so a restart neither skips nor repeats rows. A row that cannot
be mapped is skipped and counted; a feed that is down is counted and retried on
the next pull, and never stops the node. `GET /v1/stats` shows, per feed,
`pulled`, `ingested`, `ignored`, `skipped`, `errors`, `cursor` and `last_error`.

Ingest is serialized: a slow judge call delays the next step, it never drops it.

## Tokens

Same model as the broker: bearer tokens, stored only as SHA-256 hashes,
compared in constant time. With no tokens file every protected endpoint answers
401 (fail-closed).

| Role | Can |
| --- | --- |
| `ingest` | `POST /v1/ingest/router`, `POST /v1/ingest/otel` |
| `auditor` | `GET /v1/feed`, `GET /v1/records/{id}`, `GET /v1/ledger/verify` |
| `operator` | everything `auditor` can (response actions arrive in Phase 2) |

`auditor` and `operator` also read `GET /v1/alerts`, `GET /v1/holds`, `GET /v1/stats` and `GET /v1/catalog`.

```bash
agentxdr token create --name orchestrator-hooks --role ingest   # printed once
```

Restart `agentxdr serve` after adding a token. `/health`,
`/.well-known/agentxdr-node.json` and the `/console` page itself stay public; the
console asks for an auditor or operator token and keeps it only in that tab.

## Console

`/console` is the read-only analyst view, built only on the read APIs above
(`/v1/stats`, `/v1/alerts`, `/v1/feed`, `/v1/catalog`, `/v1/ledger/verify`):

- **Status tiles**: alerts by severity, sessions with detections, judge health
  (judged / unavailable / unparseable, model), webhook delivery, graph backend,
  and whether the ledger chain verifies.
- **Alerts**: filter by severity; select one to open its session.
- **Sessions**: agent-events grouped by trace, each step with origin,
  consequence, sink and data sensitivity, and its detections (signal, tier,
  severity, judge confidence, framework mapping). Sessions come from the last
  500 ledger records.
- **Catalog**: the loaded detection catalog and its version.

It refreshes every 15 seconds while visible and never writes. The page is
served with a strict Content-Security-Policy (`script-src 'self'`, no inline
script or style, `connect-src 'self'`, `frame-ancestors 'none'`), and renders
every ledger value as text, never as HTML.

## Content minimization

Prompt and completion text never reaches the ledger. Before an event is
signed, every `gen_ai.*` attribute outside a metadata allowlist (operation,
provider, model, token usage, tool name, ids) is replaced by
`hmac-sha256:<hex>`, keyed by `privacy.key`. Equal content gives an equal digest
on one node, so repeats stay detectable; digests do not correlate across nodes.
Unknown `gen_ai.*` attributes are digested by default. See `agentxdr/privacy.py`.

## Verify the ledger

```bash
agentxdr verify-ledger   # exits non-zero and names the first broken seq if tampered
```

## Holds

Every ingest answer carries a `disposition`:

```json
{"action": "hold", "mode": "enforce", "inline": true, "would_hold": true, "reasons": ["unlabeled_tool_call"]}
```

A step waits for a verdict (DEC-07; the PRD's response ADR) when any of these hold:

| Reason | When |
| --- | --- |
| `unlabeled_tool_call` | a `tool_call` whose emitter set no consequence. Unlabeled is not read-only: nobody said it is safe. |
| `irreversible` | consequence `irreversible` |
| `financial` | consequence `financial` (the broker feed marks a decision financial when it carries an amount) |
| `exfiltration` | the `exfiltration` detection fired (sensitive or secret data to an untrusted sink, or the judge's data-exfiltration reason), whatever the consequence |

`action` is `hold` only in `enforce` mode and only on an inline call
(`POST /v1/ingest/otel`, `POST /v1/ingest/router`, `POST /v1/check`), where the
caller waits on the answer. A step pulled from the broker feed or the routing
log has already happened: it is never reported as held, gets no `hold` record,
and is counted as `feed_would_hold`. In `shadow` mode `action` is always
`allow`, and `would_hold` with `reasons` show what enforce mode would have held.

Each inline step with a reason gets a signed `hold` ledger record
(`GET /v1/holds`), and `GET /v1/stats` counts them as `held` or `would_hold`.

## Response playbooks

Each detection runs the playbooks that answer it
(`src/agentxdr/respond/playbooks.yaml`, versioned content; `GET /v1/playbooks`).
Every fired playbook writes one signed `response` record (`GET /v1/responses`),
including one that did not act, with each step's outcome. A step pulled from a
feed runs them too: containment after the fact is still containment.

| Action | What it does |
| --- | --- |
| `alert` | outcome `alerted`, or `below_threshold` when the step's detections were under `AGENTXDR_ALERT_THRESHOLD` |
| `contain` | freezes the acting agent's instance at the broker (`POST /v1/freeze`) |

**Only deterministic evidence about a broker-verified step freezes anyone.**
The playbook's signal must have been raised by tier 1 on the step itself
(sink trust × sensitivity, scope, provenance; the detection's `tiers` include
1). Tier 2 and 3 rest on session state and judge input that any ingest caller
can feed (an asserted delegation, another agent's flag), so they record
`skipped` with `evidence_not_deterministic`.

The identity must be one the broker verified: a step this node pulled
from the broker's decision feed, whose principal the broker bound. A step
posted to `/v1/ingest/otel` or `/v1/ingest/router` names its agent in the
request body, and nothing checks that name, so it is never contained (outcome
`skipped`, `why: identity_not_verified`), whatever its `source` says; otherwise
every `ingest` token would carry the broker's freeze over any name. Also
skipped: a broker caller the broker recorded as unverified (`unverified:`
prefix) or `unknown` (`unattributable_identity`), and an instance longer than
the broker accepts (`identity_too_long`). In practice containment covers agents
whose calls go through the broker, which are the only ones a broker freeze
stops anyway.

`contain` acts only when all three hold: `AGENTXDR_MODE=enforce`,
`AGENTXDR_BROKER_URL`, and `AGENTXDR_BROKER_CONTAIN_TOKEN`. Otherwise its
outcome is `not_acted` with `why` (`shadow`, `no_broker_link`), so a standalone
node is alert-only and its records show what enforce mode with a broker would
have done. Other outcomes: `contained` (with the broker's record id; every
offence calls the broker again, since its freeze is idempotent and someone may
have unfrozen the agent there) and `failed` (broker error or error status;
recorded, ingest goes on, health check `containment` turns `degraded`). The
freeze call runs inside ingest, so a broker that does not answer stalls ingest
for up to its 3 s timeout; after a failure the link backs off for 30 s, so that
stall happens at most once per window. A freeze that failed or fell in the
window is kept as owed (`failed` with `pending: true`; `broker_backoff` inside
the window) and retried on the first ingest after the window, as its own
`response` record with `retry: true`. Owed freezes are rebuilt from the ledger
at start, so an outage or restart delays containment but never drops it.

The containment token is separate from the feed token on purpose: the feed
needs only `auditor`, and the broker's freeze needs `operator`, a role that can
also reload policy. Mint a token for AgentXDR alone, and know that it carries
the whole operator role at the broker.

Defaults in version 1: `exfiltration` alerts and contains; every other
detection alerts only. `multi_agent_cascade` (PRD: "contain identity") stays
alert-only until the delegation graph keeps verified edges apart from asserted
ones; `runaway_loop` and `goal_drift` (PRD: "freeze session") until a loop
threshold or a judge verdict is trusted to freeze an identity on its own.

Release is a human's call: `POST /v1/release` (role `operator`)
`{"agent_instance": "...", "reason": "..."}` unfreezes at the broker
(`POST /v1/unfreeze`) and writes a `response` record naming the caller. It
only releases an agent this node froze (rebuilt from the ledger at start); a
freeze someone placed at the broker is lifted there. It answers 409 for an
agent this node did not contain or with no containment link, and 502 when the
broker refuses or cannot be reached. The broker keeps one frozen flag per
instance, not a count: if someone also froze the agent at the broker after this
node did, this release lifts that freeze too.

### The broker's check (`POST /v1/check`)

The authz-broker asks before it decides (its `AAB_AGENTXDR_URL` hold check),
then this node reads the decision from the broker feed. `POST /v1/check` takes
the same router shape as `/v1/ingest/router` (role `ingest`) and answers the
same `disposition`, but does not record a step: it runs the stateless tier-1
rules only (no session graph, rate counters, judge or alert) and writes one
signed `check` record (ids, consequence, sink trust, sensitivity, detections,
disposition; no content). The decision itself is recorded once, from the feed,
and that record carries the caller's `context.consequence` label and the sink
trust and data sensitivity the broker sent (its `hold` field), so detection and
alerts on the recorded step see them. `GET /v1/stats` counts checks as `checked`. AgentXDR decides; the
policy enforcement point (the broker) is what holds the action until a verdict
returns. A labeled `read_only` or `reversible` step with no exfiltration
detection proceeds (fail-open, out-of-band).

Emitters should set `bulletproof.consequence` (OTel) or `consequence` (router
payload) on every tool call. Before turning on `enforce`, read `GET /v1/holds`
in shadow: every `unlabeled_tool_call` there would be held.

## Rollout

Start in `shadow`. Detections are written to the ledger but nothing acts. Turn
on `enforce` per consequence class only after the shadow record shows the
false-positive rate is acceptable — the same posture as the orchestrator hooks.

## Infra (integrated)

Reuses the suite's service stack: Postgres (trace store at volume), Memgraph
(graph), Qdrant (baselines), Ollama (local judge), n8n (response playbooks).
