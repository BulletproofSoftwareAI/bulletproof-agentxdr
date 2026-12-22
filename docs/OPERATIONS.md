# Operations

## Install

`sh install.sh` (README) runs the signed image with `compose.yaml`; the node's state is
the `agentxdr-data` volume. Settings are environment variables, set in `.env` beside
`compose.yaml`. Back up the volume; it holds the keys and the ledger.

When `install.sh` creates tokens (on the first start, or for an existing node whose tokens
file is missing) it prints them once. `sh install.sh --tokens-out FILE` writes that output
to `FILE` instead, created with mode 0600, and prints only the file's name: store the tokens
in your vault, then delete the file. `FILE` must not exist yet, and a symlink is refused too;
a relative name is taken from the folder you run `install.sh` in. A run that creates no
tokens writes no file. Any other argument is refused.

## Health

`GET /health` is public and speaks the draft `health/v1` contract: `contract`, `name`,
`version`, `status` (`ok`, `degraded` or `down`) and `checks`, one per dependency, each
`{name, status, detail}`. It answers 200 unless `down` (503).

| Check | Required | Status |
| --- | --- | --- |
| `ledger` | yes | `ok` with the record count; `down` if it cannot be read, and after a failed write until one succeeds |
| `judge` | no | `off` if not configured; `degraded` after a failed call (tier 3 is skipped until it answers) |
| `broker_feed`, `router_feed` | no | `off` if not configured; `degraded` with the error class and cursor after a failed pull |
| `containment` | no | `off` with no broker link; `degraded` after a failed freeze or unfreeze (a broker refusal is named) |
| `memory_rollback` | no | `off` while the rollback is off (experimental; see `AGENTXDR_MEMORY_ROLLBACK`) or with no memory link; `degraded` after a failed bridge call (a refused key, or a refusal by the bridge's access policy, is named); `ok` with the rollbacks held and retires owed |
| `alert_webhook` | no | `off` if not configured; `degraded` after a failed delivery |
| `siem_otlp`, `siem_syslog` | no | `off` if not configured; `degraded` after a failed export (see [SIEM export](#siem-export)) |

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

Environment. With the standalone install (`install.sh` or `compose.yaml`), put these in
the `.env` file beside `compose.yaml` and run `docker compose up -d` there. The compose
file loads that file as an `env_file` (Compose 2.24 or later), so every setting in it
reaches the container as written, the pre-0.4.0 `AGENTDR_` names included. A service
`env_file` you add in an override is read after it and wins. Three groups need care:
- Leave `AGENTXDR_DATA_DIR` and `AGENTXDR_TOKENS_FILE` unset, or set them to paths under
  `/data`: anywhere else the node key, tokens and ledger are lost when the container is
  replaced. `install.sh` refuses to go on, and the node itself refuses to start: the
  image sets `AGENTXDR_STATE_ROOT=/data`, and every state file must resolve under it,
  on that mount (symlinks followed).
- The `AGENTXDR_MEMGRAPH_*` settings need the `memgraph` extra, which the standalone image
  does not install; its compose file keeps `AGENTXDR_MEMGRAPH_URI` empty. With your own
  image, set it in a `compose.override.yaml`.
- `AGENTXDR_SIEM_SYSLOG_CA_FILE` is a path inside the container. Mount the bundle
  read-only, for example `- ./syslog-ca.pem:/run/syslog-ca.pem:ro` under `volumes:` in a
  `compose.override.yaml`, and set the setting to `/run/syslog-ca.pem`.

From the first release after 0.4.5, AgentXDR refuses to start when `AGENTXDR_MODE` is
anything but `shadow` or `enforce` (case and spaces don't matter), so a typo can't leave it
in shadow while you think it enforces. With any version, check the `mode` that `/health`
reports after a change.

| Var | Default | Meaning |
| --- | --- | --- |
| `AGENTXDR_DATA_DIR` | `.agentxdr` | node key, privacy key, tokens + ledger location |
| `AGENTXDR_TOKENS_FILE` | `<data dir>/tokens.yaml` | this node's API tokens: `{tokens: [{name, sha256, roles, tenant?}]}` (see [Tenants](#tenants-business-units)) |
| `AGENTXDR_MODE` | `shadow` | `shadow` records, `enforce` acts: inline ingests that must wait for a verdict come back `hold` (see [Holds](#holds)) |
| `AGENTXDR_BROKER_URL` | — | broker base URL; when set, its decision feed is pulled, and with a containment token playbooks can freeze agents there |
| `AGENTXDR_BROKER_TOKEN` | — | bearer token for the broker; the feed needs the `auditor` role |
| `AGENTXDR_BROKER_CONTAIN_TOKEN` | — (alert-only) | broker token with the `responder` role only (brokers after 0.3.1), used only for `/v1/freeze` and `/v1/unfreeze` of an agent class. Responder-only is required for release on brokers after 0.4.0: an `operator` token there still freezes, but the broker refuses its unfreeze (step-up required). `operator` works for both only on brokers 0.4.0 and older, and is the only choice on 0.3.1 and older (see [Response playbooks](#response-playbooks)) |
| `AGENTXDR_MEMORY_URL` | — (rollback off) | the memory governance bridge's base URL (bulletproof-memory's rollback API, `POST /memory/rollback`); with the key and enforce mode, the `rollback` action retires the memory ids a poisoned write names (see [Memory rollback](#memory-rollback)) |
| `AGENTXDR_MEMORY_KEY` | — (rollback off) | the bridge's `x-api-key`. On a bridge with per-principal access, use a key of its own principal holding only the `read` and `rollback` grants (see [The bridge key and its grant](#the-bridge-key-and-its-grant)); the bridge's operator key also works but holds every grant. Either way it can retire and restore any memory: keep it in a secrets store, never in a file under version control. AgentXDR never logs or records it |
| `AGENTXDR_MEMORY_ROLLBACK` | — (rollback off) | **experimental.** `experimental` turns the memory rollback on; any other value, or unset, leaves it off: the `rollback` action records `not_acted` / `memory_rollback_off`, no retire, owed retry or undo reaches the bridge, and existing records still replay (see [Memory rollback](#memory-rollback), including its known gaps) |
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
| `AGENTXDR_SIEM_OTLP_URL` | — (off) | export each alert as an OTLP/HTTP JSON log record to this URL, e.g. `http://collector:4318/v1/logs` |
| `AGENTXDR_SIEM_OTLP_HEADERS` | — | headers for that export, `key=value,key2=value2` (the `OTEL_EXPORTER_OTLP_HEADERS` form, values URL-decoded), e.g. `authorization=Bearer%20<token>` |
| `AGENTXDR_SIEM_SYSLOG_URL` | — (off) | export each alert as an RFC 5424 syslog message: `udp://host[:514]`, `tcp://host[:601]` or `tls://host[:6514]` |
| `AGENTXDR_SIEM_SYSLOG_FACILITY` | `local0` | syslog facility name (`auth`, `authpriv`, `daemon`, `local0`…`local7`, …) |
| `AGENTXDR_SIEM_SYSLOG_CA_FILE` | system CAs | CA bundle that verifies a `tls://` receiver's certificate |
| `AGENTXDR_CONSOLE_IDLE_MINUTES` | `15` | console signs out after this many minutes without a person's input (pointer, key, wheel, touch); background refresh does not count; `0` = off, at most `1440` |
| `AGENTXDR_CONSOLE_ORIGINS` | — | comma-separated exact origins (`scheme://host[:port]`) allowed to send writes when a proxy in front rewrites `Host`; same-origin use needs nothing |

Until 0.5.0, each `AGENTXDR_*` variable that is unset falls back to its pre-0.4.0 `AGENTDR_*` name, and with `AGENTXDR_DATA_DIR` unset an existing `.agentdr` data dir is used when `.agentxdr` does not exist, so a node from before the rename keeps its keys, tokens and ledger.

## Detection

The catalog (`src/agentxdr/detect/catalog.yaml`) is versioned content: each
entry's severity, framework mapping, response hint and thresholds live there,
and every detection record carries the catalog version. `GET /v1/catalog`
shows the loaded catalog; `GET /v1/stats` shows the graph backend, judge model
and counters (`judged`, `judge_unavailable`, `judge_unparseable`, `alerts`,
`alerts_delivered`, `alerts_failed`, `alerts_dropped`, and the `siem_*` counters
when [SIEM export](#siem-export) is on). Watch
`judge_unavailable`: a down judge never blocks ingest, it only stops tier 3.

### Delegation (A2A) detections

A step's `delegated_by` (the agent that handed it the work: `bulletproof.delegated_by`
on an OTel span, or the parent decision's agent on the broker feed) is a delegation
edge. Six rules read those edges (catalog version 2); all are alert-only
(playbook `alert-delegation-abuse`), since an edge is the delegate's own claim.

| Detection | Tier | Fires when |
| --- | --- | --- |
| `delegation_scope_escalation` | 2 | the delegate calls a tool outside its delegator's grant, or holds a grant wider than it |
| `delegation_principal_switch` | 2 | the delegate acts for a different human principal than its delegator (names neither) |
| `unverified_delegator` | 1 | the delegator is one the broker could not verify (`unverified:` prefix) |
| `delegation_cycle` | 2 | a new edge whose delegate already (transitively) delegates to its delegator: the edge that closes a loop, once |
| `delegation_depth` | 2 | the longest chain through a new edge is longer than `max_depth` (default 4, 1 to 9) hops, whichever end arrived first |
| `delegation_fan_out` | 2 | one agent delegates to `fan_out_threshold` (10, 2 to 256) distinct agents within `window_seconds` (60); again as that burst doubles |

**Everything is per session.** The five tier-2 rules compare steps of one session
(trace) only, from state the engine keeps itself (not the shared graph store):
- **No cross-session joins.** A reusable agent that hands work to a peer in one task
  and takes work from it in another has made no loop. A chain of one-hop tasks is no
  deep chain. An orchestrator starting one worker per request is no fan-out.
- **No re-fires and no silencing.** These rules read nothing from the graph store, and
  run before any rule that does. A restart or a second node neither re-fires them nor
  silences them.
- **Several nodes:** a session whose steps are split between nodes is judged per node.

**What a delegate is compared with.**
- **Grant:** the union of the scopes on the delegator's own tokened steps in the
  session. An agent that uses a read token and a write token holds both.
- **Principal:** the person the delegator acted for.
- **Relays:** a relay agent with no grant or principal of its own does not hide its
  delegator's. The delegate is compared with the nearest agent above it in the session
  that has one, named as `granted_by` or `principal_of`.
- **Not grants:** the broker feed's `scope` (one decision's verb), and a blank scope or
  principal.
- **Unknown delegators:** a delegator not yet seen in the session (for one, a parent
  span that arrives after its child's) fires neither rule.

**Cycle and depth.**
- **Loops:** the session's edges form a graph without loops. An edge that would close
  a loop is reported once and kept apart. A loop of any length is seen, and no agent
  is counted twice in a chain.
- **Depth** is the longest chain, not the shortest, so a shortcut edge does not hide a
  long chain. It is reported up to 10 hops; past that, the detection's `at_least` is
  true.

**Fan-out** counts distinct delegates in the busiest window by the steps' own
timestamps.
- **Late or early steps:** nothing is dropped because of the latest step's time, so
  one late or early step does not clear the count.
- **Repeat alerts:** within a window it fires at the threshold, then at 2×, 4×...
  that count. A burst at another time is reported afresh.

**Bounds.**
- **Per session:** at most 1,024 agents, 4,096 edges and 256 tracked delegates per
  delegator. At a limit, new ones are not tracked (`delegation_session_full` in
  `/v1/stats`).
- **Grants:**
  - **Small grants:** up to 16 tools are kept exactly.
  - **Wider grants** are kept as a fixed 1 KB keyed filter. It never reports a tool
    the delegator held as missing, so it adds no false findings. It sometimes reports
    a tool the delegator never held as held, which misses a finding: about 1 in 4,000
    for 256 tools, 1 in 40 for 1,024, and more beyond.
  - **Too wide:** a step naming more than 4,096 tools makes the grant too wide to
    track. Its delegates are then not judged against it (`delegation_grant_too_wide`).
- **Long strings:** ids, principals, sessions and tools over 128 characters are kept
  as keyed digests.
- **Per node:** a budget of 500,000 units.
  - **What counts:** a session costs 4 (even an empty one). Each agent, edge, tracked
    delegate, delegator, remembered alert and exact grant tool costs 1. A filter
    costs 16.
  - **Per step:** one step adds fewer than 30 units, so pushing out other sessions
    takes tens of thousands of steps.
  - **Past the budget:** the least recently active sessions are dropped whole
    (`delegation_evictions`), so a flood of new sessions can push out an old session's
    state.

**Limits.** Every edge is the delegate's own claim on `/v1/ingest/*`, and a caller
can avoid the matching rule by:
- leaving `delegated_by`, `scope` or `principal` out;
- stamping steps further apart than the window;
- splitting work across sessions;
- reporting steps under the delegator's own agent id. That widens the delegator's
  grant, or makes it too wide to track, so its delegates are judged less.

That is why all six rules only alert.

The judge sees plaintext in memory on high-consequence or already-flagged
steps only. Point it at a local model; a hosted endpoint would send prompt and
tool content off the host.

## SIEM export

Alerts can go to any SIEM that reads OpenTelemetry logs or syslog. Both exports are
off until configured, and both can be on at once. A setting that does not parse stops
the node at start, rather than leaving it to run without export. That includes a bad
URL or port, a header value that is not visible ASCII or that names a header the
exporter sets itself (such as `content-type`), and a CA bundle that cannot be read.

- **OTLP** (`AGENTXDR_SIEM_OTLP_URL`): one OTLP/HTTP JSON `ExportLogsServiceRequest` per
  alert, holding one log record. Resource `service.name=agentxdr`; scope
  `agentxdr.alerts`; `severityNumber` 17/13/9 for high/medium/low. The attributes are
  `event.name=agentxdr.alert`, `agentxdr.alert_id`, `agentxdr.record_id` (the step),
  `agentxdr.trace_id`, `agentxdr.agent_id`, `agentxdr.severity`, `agentxdr.mode`,
  `agentxdr.signals` (array), `agentxdr.ledger.seq` and `agentxdr.ledger.hash`. The body
  is the alert as JSON. Point it at an OpenTelemetry Collector (`otlphttp` receiver)
  and route it on from there.
- **Syslog** (`AGENTXDR_SIEM_SYSLOG_URL`): one RFC 5424 message per alert, with
  APP-NAME `agentxdr` and MSGID `alert`. Severity is error/warning/notice for
  high/medium/low. The structured data `[agentxdr@32473 …]` carries the same ids, the
  signals, `seq` and `hash`, and the message is the alert as JSON (UTF-8, with a BOM).
  - **Transports.** TCP and TLS use octet-counted framing (RFC 6587/5425); TLS verifies
    the receiver's certificate and name. On UDP, an alert over 8192 bytes is sent
    without its detections list and marked `truncated="detections"`.
  - **Structured-data id.** 32473 is the enterprise number IANA reserves for examples;
    rewrite it in the receiver if your site needs its own.

Exported alerts are exactly the signed `alert` records (`GET /v1/alerts`), so the
`seq` and `hash` in a SIEM entry can be checked against the ledger
(`GET /v1/ledger/export`). Nothing else is exported. Alerts carry ids, signals and
digests, never prompt or tool content.

Export is best effort, like the webhook. Each sink has its own bounded queue (1000)
and thread, so export never holds up ingest, and a slow or down sink never holds up
the other one.
- **Counters** (`GET /v1/stats`): per sink, `siem_otlp_sent` / `_failed` / `_dropped`
  and `siem_syslog_sent` / `_failed` / `_dropped`. `_dropped` counts alerts that
  arrived while that sink's queue was full.
- **Health:** a failed send makes `siem_otlp` or `siem_syslog` `degraded` in
  `/health` until the next success.
- **Retries:** a failed send is not retried. Before each send, a TCP or TLS stream the
  receiver has closed is detected and reopened. A send on an open stream that fails
  is tried once more on a new one.
- **Shutdown:** the node sends what is queued for up to 5 seconds in all, then stops;
  what is left is counted as dropped.
- **Backfill:** the ledger stays the record of truth. Page `GET /v1/alerts` to
  backfill a SIEM after an outage.
- **Timestamps:** an export carries the alert record's time (when the node signed
  it), not the time it was sent.
- **Field safety:** `agent_id` and `trace_id` are the sender's own values. In syslog
  structured data, their control characters are written as escapes, so a value cannot
  start a new message. On UDP, an alert still too large without its detections has
  its free-text ids cut to 256 characters (`truncated="detections,fields"`).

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
| `auditor` | read: `GET /v1/feed`, `GET /v1/records/{id}`, `GET /v1/ledger/verify` and the reads below |
| `analyst` | everything `auditor` can, plus alert triage (`POST /v1/alerts/{id}/triage`, `POST /v1/alerts/triage`) and cases (`POST /v1/cases`, `POST /v1/cases/{id}/notes`, `/links`, `/status`) |
| `operator` | everything `analyst` can, plus `POST /v1/release` (with step-up) |

`auditor`, `analyst` and `operator` all read `GET /v1/alerts`, `GET /v1/cases`, `GET /v1/cases/{id}`, `GET /v1/cases/{id}/export`, `GET /v1/holds`, `GET /v1/verdicts`, `GET /v1/responses`, `GET /v1/playbooks`, `GET /v1/stats`, `GET /v1/catalog` and `GET /v1/ledger/export` (the ledger as JSON lines, each row as stored, so it verifies offline), and may sign in to the console. Any role reads `GET /v1/whoami`. `analyst` cannot release, change the mode, change playbooks or manage tokens (the node has no API for the last three: the mode and playbooks are configuration, tokens the CLI).

```bash
agentxdr token create --name orchestrator-hooks --role ingest   # printed once
agentxdr token create --name alice --role analyst                # a person who triages alerts
```

### Tenants (business units)

One node can serve several business units. A token's `tenant` decides whose data every
request it signs reads and writes; a token without one belongs to the `default` tenant,
so a node whose tokens name no tenant is the single-tenant node it always was.

```bash
agentxdr token create --name fin-hooks --role ingest --tenant finance
agentxdr token create --name fin-alice --role analyst --tenant finance
```

```yaml
tokens:
  - {name: fin-alice, sha256: 9f86d0…, roles: [analyst], tenant: finance}
```

Each tenant's files, under the data dir (`AGENTXDR_DATA_DIR`, `/data` in the image):

| Tenant | Ledger | Privacy key | Feed cursors |
| --- | --- | --- | --- |
| `default` | `ledger.db` (as on a single-tenant node) | `privacy.key` | `feeds.json` |
| `t` | `tenants/t/ledger.db` | `tenants/t/privacy.key` | none (the feeds are the default tenant's) |

The node key and the tokens file (`tokens.yaml` in the data dir by default) serve every
tenant: one node key signs every tenant's ledger.

- A tenant id is 1 to 32 lower-case letters, digits and inner hyphens (`finance`,
  `bu-emea`). Token names stay unique across tenants, and one token may not be listed
  under two tenants. Restart `agentxdr serve` after adding a tenant's first token.
- The tenant comes only from the token. No header, query or body field picks one.
- Each tenant has its own ledger, privacy key, correlation graph, detection state,
  alerts, triage, holds, cases, console records, judge client and SIEM exporter: the
  default tenant in the data dir as before, tenant `t` in `<data dir>/tenants/t/`
  (`tenants/` and each tenant folder made 0700 at start). Keep the data dir itself
  writable by the node's account only: whoever can write it can replace `tenants/`.
  Business units need Linux or macOS: on native Windows the node cannot check a folder's
  owner and refuses to start with a tenant's token.
  A tenant folder, ledger or key
  that is a symbolic link, resolves elsewhere, lies off `AGENTXDR_STATE_ROOT`, or has
  more than one hard link (SQLite side files included), or is the same folder or file as another tenant's (a bind mount), is refused at start; with business units, so is a default
  ledger or key that is a symbolic link or has another hard link. Every ledger is
  signed with the one node key from `/.well-known/agentxdr-node.json`. On a shared
  Memgraph, tenant `t`'s labels are prefixed `AgentDRT_<t>_` (hyphens as underscores);
  the default tenant keeps `AgentDR…`.
- Every `/v1` route answers from the caller's tenant only (the detection catalog and playbook list are node-wide and hold no tenant data). Another tenant's record,
  alert, case, session, rollback or agent class answers exactly as an id that exists
  nowhere (404, or 409 for release and undo), and nothing is recorded.
- The broker and event-router feeds, containment, the memory rollback and broker
  verdicts are node-wide and belong to the default tenant. A business unit ingests over
  HTTP and is alert-and-case only. The mode is node-wide, and on an enforce-mode node a
  business unit's holds are recorded but nothing resolves them, so run a node with
  business units in shadow mode (`serve` warns when it starts in enforce mode with one).
- `AGENTXDR_ALERT_WEBHOOK` is the default tenant's: a business unit's alerts are not
  posted there (the webhook may be an event-router this node pulls, which would carry
  them into the default ledger). They reach the SIEM export and the tenant's API.
- A business unit's alerts carry `tenant` (in the record, the OTLP attribute
  `agentxdr.tenant` and the syslog `tenant=` parameter), and its
  `/v1/whoami`, console sign-in and `/v1/stats` name it; the console shows
  `tenant: <id>`. Its `/v1/stats` shows its own SIEM counters and an empty `feeds` block.
- `GET /health` stays node-wide. With tenants it shows no counts, reports each
  per-tenant dependency (judge, SIEM) as its worst tenant's, and adds `tenant_ledgers`
  (`all readable` or how many are not), naming no tenant.
- A business unit's case export prints `verify-case` with its `--ledger`.
- Verify a tenant's ledger on the host with `agentxdr verify-ledger --tenant finance`;
  replay it with `agentxdr replay --ledger <data dir>/tenants/finance/ledger.db`. There
  is no cross-tenant read API. The design: `docs/specs/2026-12-21-agentxdr-multi-tenant-spec.md`.

#### A ledger or folder the node refuses

At start the node writes one record to each ledger, the default tenant's included, and rolls it
back. A ledger that does not take it stops the start, as does a tenant folder that is not the
node's own: `serve` prints one `error:` line with the reason and exits 2. The trial record is not
kept. What the start did before the refusal stays: a new, empty ledger or key, an added index,
mode 0700 on a business unit's folder. While the node runs, `/health` is `down` (503) from a failed
ledger write until one succeeds, and while a business unit admitted after the start cannot be
opened. It names the default ledger; for business units it says how many, because it is public,
and the node's stderr names the file.

- A folder of the node's account that `cannot be read`: `chmod 700 <folder>`.
- A folder that `has an access list` (macOS): `ls -lde <folder>` shows it, `chmod -N <folder>`
  removes it. A new folder can inherit one from the data dir, whose own list is yours to check.
- A ledger that `does not take a write` because the file or its folder is read-only, both the node's
  own account's: `chmod 600 <folder>/ledger.db`, `chmod 700 <folder>`.
- A full or read-only disk: free it or make it writable, then start the node again.
- `database is locked`: another process has the ledger open, a backup or a `sqlite3` shell, say.
  End it, then start the node again.
- A folder or file that is a symbolic link, resolves elsewhere, has another hard link, or is the
  same as another tenant's: it may be another tenant's ledger. Put a backup of this tenant's in
  its place as below; step 4 shows whose it is. The privacy key does not show whose it is: take it
  from the same backup.
- A ledger that is `of` another tenant, `not of` this one: it was put in the wrong folder. Every
  business unit's ledger begins with a signed `ledger_owner` record, and its alerts name the unit.
  So does the default tenant's when this version made it. Move it out and put this tenant's own back.
- A ledger that `does not begin with an owner record`: a build from main wrote it before that
  record existed, it is the default tenant's, or it is empty. Move `ledger.db*` out of the folder
  and keep them (`verify-ledger --file` still checks them); the node starts a new ledger. Never put
  such a ledger in the default tenant's place: a default ledger from 0.4.x has no owner record
  either, so if it holds no alert, nothing in it shows that it is a business unit's, and the node
  serves it. A node with business units prints `warning: nothing in <ledger> shows whose it is`.
- A ledger whose `chain is broken at record` N: records were changed, removed or put in from
  another ledger, so its owner record does not speak for all of them. Only a node with business
  units refuses it, for the default tenant's ledger too; at each start such a node checks every
  record's hash and the last signature, which covers them all (measured: 0.8 seconds for 100,000
  records on an idle laptop, several times that on a busy one). If only the signature of an
  earlier record is damaged, its content is still proven that way: the node starts, and
  `verify-ledger`, which checks every signature, names the record. Keep the
  file, and put back a backup that `verify-ledger` calls intact. A node without business units
  starts on a damaged record and goes on recording; `verify-ledger` and `GET /v1/ledger/verify` show
  the break. (One exception: a record number changed to the highest possible value leaves no room
  for a next record, and the start is refused in one line.) Known limits there:
  - A list that contains a damaged record can answer 500 (`/v1/alerts`, `/v1/holds`, `/v1/verdicts`,
    `/v1/responses`, `/v1/cases`, `/v1/feed`), and `GET /v1/ledger/export` can end before the last
    record although it answered 200. The web console loads all these lists at sign-in, so it may not open: use
    `agentxdr verify-ledger` on the node.
  - A record the node cannot read back is left out of its triage, case, verdict and response state,
    as if it had not been written, without a message. In enforce mode an owed freeze whose
    cancellation is the damaged record can be sent to the broker again.
- A folder or file of another account: do not repair the files in place, copy them. A copy is a
  new file with no other name, so nothing outside changes owner.
  1. Stop the node.
  2. As an administrator make a new folder outside `tenants/` (`mkdir -m 700 <new>`) and copy the
     ledger, every file SQLite keeps beside it and the privacy key:
     `cp -P <folder>/ledger.db* <folder>/privacy.key <new>/`. `ledger.db*` covers `-journal`, `-wal` and
     `-shm`; without them the last writes can be lost. `-P` copies a symbolic link as a link, and
     the node refuses one.
  3. Give the new folder to the node's account, and let that account write the files, since a copy
     keeps a read-only mode: `chown -hR <node account> <new>`, then
     `find <new> -type f -exec chmod 600 {} +`. `ls -la <new>` must show regular files only, each
     `-rw-------`, and `drwx------` for the folder.
  4. As the node's account: `agentxdr verify-ledger --tenant <id> --file <new>/ledger.db`. Go on only
     if it says `ledger intact`; it refuses another tenant's ledger by name, and an empty
     one. The default tenant's id is `default`. For its ledger from 0.4.x you see
     `note: nothing in it shows whose it is`: make sure yourself where the copy came from. If it reports an unfinished write, let SQLite roll it back in the copy
     (`sqlite3 <new>/ledger.db "PRAGMA integrity_check"`) and run it again.
  5. Move the old folder out of `tenants/` and the new one into its place. Keep the old one until
     the node has run and `verify-ledger --tenant <id>` passes.
  For the default tenant copy the same files out of the data dir and put them back there.

`verify-ledger` opens a ledger read-only and changes nothing in it. It needs no privacy key. A
ledger it could not read `was not checked`: it says why and exits 2. While the node writes it
waits up to 5 seconds, then says `it is busy`: run it again. Records cut off at the end cannot be
seen from the ledger alone, since what is left is a whole chain: compare its last record with a
newer export or backup. The node uses SQLite's rollback
journal (`journal_mode=delete`), which can be read without writing anything. Reading a ledger that
someone switched to WAL mode writes files beside it, so it is not checked either: copy
`ledger.db*` to a new folder, switch the copy back
(`sqlite3 <new>/ledger.db "PRAGMA journal_mode=delete"`) and check it with `--file`.

### Step-up on destructive requests

`POST /v1/release` needs a step-up in its body, checked on that request (the same
contract as the authz broker's):

```json
{"agent_class": "research",
 "step_up": {"token": "<your own token, re-entered>", "reason": "<why, 8 to 500 characters>"}}
```

The re-entered token must be the same token as the `Authorization` bearer (compared
by its stored hash, in constant time): another valid token, even another operator's,
is refused. The reason is stripped and must be 8 to 500 characters. Without
`step_up` the answer is 403 `step-up required…`; a wrong token or a bad reason is
403 `step-up refused…`. The reason and the caller's token name go on the signed
`response` record (`actor`, `reason`, `step_up: true`) and into the broker unfreeze
reason; the re-entered token is only hashed for the comparison, never stored,
logged or echoed (a malformed body, on this or any route, answers 422 with each
error's location, type and message only, never the input; an unknown id in a body
answers 404 with its place in the list, such as `alert_ids[2]`, not the id). The top-level `reason` field of 0.4.x is gone: a body that
still sends it answers 403 `step-up required` without `step_up`, and 422 with it.

A script or other non-console caller sends the same body, re-entering the token it
already holds:

```bash
curl -fsS -X POST http://127.0.0.1:8701/v1/release \
  -H "Authorization: Bearer $OPERATOR_TOKEN" -H 'Content-Type: application/json' \
  -d "{\"agent_class\": \"research\", \"step_up\": {\"token\": \"$OPERATOR_TOKEN\", \"reason\": \"cleared after review\"}}"
```

### Alert triage

`POST /v1/alerts/{alert_id}/triage` (`analyst` or `operator`) takes
`{"status": "new" | "acknowledged" | "false_positive" | "escalated", "note": "…"}`
(note optional, at most 1000 characters; no other fields). It writes one signed
`triage` record: `alert_id`, `status`, `note`, `actor` (the token's name), `roles`,
`previous_status`. `alert_id` is the alert record's own id, which `GET /v1/alerts`
now returns as `alert_id` (its `record_id` stays the step the alert is about). An id
that is not an alert answers 404. Setting the status and note an alert already has
is answered (`recorded: false`) and not recorded again.

`POST /v1/alerts/triage` takes `{"alert_ids": [...], "status": …, "note": …}` with 1
to 200 ids and writes one record per alert (a repeated id is triaged once). If any id
is not an alert the answer is 404 and nothing is recorded.

Each token may triage at most 400 alerts per minute (a sliding 60-second window):
every distinct alert a request names counts, recorded or not, and a request that
would go over answers 429 (`Retry-After: 60`), records nothing and is not counted.
400 is two full 200-alert bulk actions a minute, so normal console use (a bulk
acknowledge of every shown alert, then a bulk status change) fits, while one
analyst token cannot write more than 400 triage records a minute. The limit is
`Config.triage_per_minute` (`0` turns it off); it has no environment variable. A
404 for an unknown id is counted, since its ids were checked.

`GET /v1/alerts` gives each alert a `triage` object with its latest status (`new`
when never triaged, plus `note`, `actor`, `ts` and `record_id` once triaged), and
`?status=` returns only alerts in that status (the limit applies after the filter).
The latest status is rebuilt from the ledger at start. An alert put on a case
becomes `escalated`, with `case <case id>` as the note (see Cases below); setting
`escalated` by hand links nothing. Triage changes nothing an agent does.
`GET /v1/stats` counts `triaged_<status>`.

### Cases

A case is an analyst's working file on one incident (C2.6). Everything about it is
a signed `case` record on the ledger, so it is rebuilt at start like triage, and
an auditor can see who opened, noted, closed or exported it.

| Route | Who | Does |
| --- | --- | --- |
| `GET /v1/cases` | reader | cases, with `?status=open` or `closed` |
| `POST /v1/cases` | analyst, operator | `{"title", "alert_ids": [...], "trace_ids": [...], "note"}`: open a case from alerts and/or sessions (trace ids); the case id is its `open` record's id |
| `GET /v1/cases/{id}` | reader | the case, its notes, and its timeline (`?limit=`, newest 500 by default, up to 2000) |
| `POST /v1/cases/{id}/notes` | analyst, operator | `{"text"}`: a note |
| `POST /v1/cases/{id}/links` | analyst, operator | more `alert_ids` and/or `trace_ids` |
| `POST /v1/cases/{id}/status` | analyst, operator | `{"status": "closed" or "open", "note"}`: close or reopen |
| `GET /v1/cases/{id}/export` | reader | the case's records as stored, plus a signed export record |

Rules: a title is 1 to 200 characters, a note 1 to 4000; one request names at most
200 alerts and 50 sessions. An id that is not an alert record, or a trace this node
has never seen a step or check for, is 404 and nothing is recorded. A closed case
takes no notes or links (409) until it is reopened. Linking ids already on the case,
or setting the status it already has with no note, is answered and not recorded.
Alerts put on a case are triaged `escalated` (one `triage` record each, note
`case <id>`) unless they already are, and count against the token's triage budget.
Each token may make 120 case changes a minute (`Config.case_writes_per_minute`, `0`
off, no environment variable; 429 with `Retry-After: 60` and nothing recorded) and
one case export every 10 seconds.

**Timeline.** Built from the ledger when asked, never stored: every step and hold
check of the case's sessions (its trace ids and the sessions of its alerts), their
detections, alerts, holds and responses, the verdicts on those holds, the triage of
the case's alerts, and the case's own records, in ledger order.

**Export and verification.** `GET /v1/cases/{id}/export` answers a JSON document
(`format: agentxdr.case-export/v1`) carrying each timeline record as stored (body,
hash, previous hash, signature) and a signed `export` record listing how many
records it carries and the digest of their `[seq, hash]` list. Check it with:

```bash
agentxdr verify-case agentxdr-case-<id>.json --public-key <node public key> --ledger <ledger.db or a GET /v1/ledger/export file>
```

Take the public key from `/.well-known/agentxdr-node.json` (or run it on the node,
where it reads the node key and `ledger.db` by default); the copy inside the export is
not trusted. It exits 0 when every record's hash and the node's signature verify,
the signed count and digest match the records carried (so a record altered, added
or left out fails), the case summary in the file is what the case's own records
say, and the ledger is an intact chain holding each exported record at its sequence
number. Without a ledger it exits 2, unless `--no-ledger` asks for the export to be
checked on its own (`--ledger` and `--no-ledger` are exclusive). The same check is
`agentxdr.cases.verify_case_export` in Python.

The case summary, notes and timeline of one `GET /v1/cases/{id}` answer, and the
records of one export with the export record that lists them, are each read in one
snapshot of the ledger: no other record lands in between. Case reads go through
ledger indexes (on trace id, the step a detection or hold is about, a triage's
alert, and a case record's case), created when the node starts; on a large existing
ledger the first start after upgrading takes longer while they are built.

Restart `agentxdr serve` after adding a token. `/health`,
`/.well-known/agentxdr-node.json` and the `/console` page itself stay public; the
console asks for an auditor, analyst or operator token and keeps it in the page's memory
only, so reloading the page signs you out (an `ingest` token cannot sign in).

Console sign-in (`POST /v1/console/signin`), sign-out (`POST /v1/console/signout`,
with its cause: `user`, `idle`, `unload` when the page is closed or reloaded, or
`error` when the console could not load after signing in) and every ledger export
are signed `console` records naming the token, so an auditor can see who used the
console and who took a copy of the ledger. Nothing is enforced from them. Repeated
sign-ins or sign-outs from one token within 60 seconds are recorded once; one token
may export once every 10 seconds. `/v1/feed` leaves these records out unless asked
with `include_console=true`. Idle sign-out drops the token from the page; it does
not revoke it, so a copied token stays valid until it is removed from the tokens file.

A write that a browser marks as coming from another site (`Sec-Fetch-Site:
cross-site` or `same-site`), or, from a browser without that header, whose `Origin`
is not this host (compared case-insensitively, default ports dropped), answers 403
before the token is checked. Ingest clients, the
broker and the CLI send neither header and are not affected.

## Console

`/console` is built on the APIs above (`/health`, `/v1/stats`, `/v1/alerts`,
`/v1/feed`, `/v1/catalog`, `/v1/ledger/verify`, `/v1/holds`, `/v1/verdicts`,
`/v1/responses`, `/v1/playbooks`, `/v1/cases`). What it shows follows the roles the node
returns at sign-in: an auditor sees a read-only view, an analyst also gets the
triage and case controls, an operator also gets Release and Undo (memory rollbacks). Controls a role cannot use are
hidden or disabled; the node checks every request regardless.

- **Status tiles**: alerts by severity, sessions with detections, judge health
  (judged / unavailable / unparseable, model), webhook delivery, graph backend,
  and whether the ledger chain verifies.
- **Alerts**: each alert's triage status; filter by severity and by triage
  status (on the alerts loaded, the newest 200); select a row to open its session.
  Analysts and operators get a Triage button per alert (status and an optional
  note) and checkboxes with "Acknowledge selected" (and "Set status…") for up to
  200 alerts at once, and "Open case…" for the selected alerts.
- **Cases** (also at `/console/cases`, which opens the page on this view): open,
  closed or all cases; the selected case's alerts, sessions, notes and timeline (each
  record with its sequence number and hash). Analysts and operators open cases (New
  case, from selected alerts, or from a session), add notes, and close or reopen
  them; anyone signed in can Export, which downloads the export to check with
  `agentxdr verify-case`.
- **Sessions**: agent-events grouped by trace, each step with origin,
  consequence, sink and data sensitivity, and its detections (signal, tier,
  severity, judge confidence, framework mapping). Sessions come from the last
  500 ledger records. Analysts and operators can open a case for a session.
- **Holds**: each held (enforce) or would-hold (shadow) step with its reasons,
  and the broker verdict linked to it, if a person has given one (`GET /v1/holds`
  now returns each hold's own record id as `hold_id`, the `hold_record_id` a
  verdict names).
- **Responses**: the classes this node has contained or still owes a freeze for,
  the memory rollbacks it holds or still owes, then every response record
  (playbook steps and outcomes, releases and undos with who and why). An
  operator's Release or Undo opens a step-up dialog that asks for the token again
  and a reason, sends them in that one request, and clears the token field at once,
  also when the node refuses or the dialog is cancelled; the token is never kept.
- **Playbooks**: the loaded playbooks (read-only), their version and whether the
  containment link is configured.
- **Catalog**: the loaded detection catalog and its version.
- **Health**: the `/health` document: overall status, mode, version and each
  check (ledger, judge, broker feed, event-router feed, containment link, memory
  rollback link, alert webhook, SIEM OTLP and syslog export) with its detail.

It refreshes every 15 seconds while visible. Its only writes are sign-in,
sign-out, triage, cases, release and rollback undo, each a signed record. The page is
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

Each record's hash and signature are checked, the chain of previous hashes, and that
the stored columns repeating body fields (seq, record id, time, kind, previous hash)
agree with the signed body, since the node selects records by those columns. Each
stored body must be exactly the signed bytes, not merely the same JSON: SQLite reads
the first of two repeated keys and Python the last, so a body that parses the same
way in one could read differently in the other.

## Forensic replay

```bash
agentxdr replay --ledger ledger.jsonl --public-key <hex>            # every session
agentxdr replay --ledger ledger.db --public-key <hex> --trace trc_1  # report one session
agentxdr replay --ledger ledger.jsonl --public-key <hex> --expect-head 1234:sha256:<hex>
```

`replay` verifies the whole ledger first: every hash, signature and link, and the
stored columns against the signed bodies.
- **Accepted input:** a `ledger.db` or a `GET /v1/ledger/export` file.
- **Key:** pin the public key from `/.well-known/agentxdr-node.json`. On the node
  itself, the key and ledger default to the node's own.
- **A ledger that does not verify is not replayed:** one altered record fails the
  whole run (exit 1) and names its seq.
- **The end of the ledger:** a chain checked from seq 1 cannot show that records were
  removed from its end, so it needs an anchor kept outside the ledger.
  - **Pinning:** `--expect-head SEQ:HASH` names a record the ledger must hold. Keep
    the head apart from the copy:
    - `GET /v1/ledger/export` returns the head it ends at in the
      `X-AgentXDR-Ledger-Head` header, so a copy and its head can be stored separately
      (the head in a ticket or a SIEM).
    - `GET /v1/ledger/verify` returns the node's current head, while the chain is
      intact.
    - Never pin the head `replay` prints from the copy itself.
  - **What fails:** a ledger that ends before that seq, or holds another record there.
  - **A ledger longer than its pin** is proven up to the pin, and the report counts the
    later records. It exits 3, since those records are not anchored. Pin the export's
    own head to prove a whole copy.
  - **Unpinned runs:** `replay` prints the head and whether it was pinned. A run with
    no pin exits 3 even when everything reproduced, unless `--unpinned` is passed.
  - **Empty ledgers** never pass.
- **Exit codes:**

  | Code | Meaning |
  | --- | --- |
  | 0 | reproduced, and the ledger ends exactly at its pin (or `--unpinned` passed) |
  | 1 | failed verification, did not reproduce, or a problem was found |
  | 2 | unreadable ledger, key or catalog, a malformed `--public-key`, or a bad `--expect-head` |
  | 3 | reproduced, but the end of the ledger is not anchored |

It then feeds every recorded step, in ledger order, to a fresh engine with an
in-memory graph, as the node did at ingest. State that spans sessions (call rates,
tainted memory, flagged agents, delegation edges) is therefore rebuilt as it was.
For each step it reports on, it compares the signals it raises, and the severity of
each tier-1/2 finding, with the step's signed `detections` record. Each `detections`
record must belong to exactly one earlier step; one for no step, a second for one
step, or one that does not parse is a problem. A record "does not parse" when it
lacks a string `record_id`, repeats a signal, or has a finding without a known
severity (`low`, `medium`, `high`) and tiers (1, 2 or 3). With `--trace`, a step outside the
sessions asked about that does not reproduce is a problem too, since it shapes later
findings. The exit codes are in the table above; `--json` prints the full report.

| Step status | Meaning |
| --- | --- |
| `reproduced` | the replay raised exactly the recorded signals (apart from `recorded_only`) |
| `mismatch` | it raised a signal the node did not, missed one the node raised, or gave one another severity |
| `catalog_differs` | recorded under a catalog version no catalog was given for; add it with `--catalog` |
| `catalog_ambiguous` | the step's catalog version is not recorded, and versions it could have run under give different results |

**Catalog versions.** Each step is replayed under the catalog version it was recorded
under, so a ledger that spans a catalog upgrade replays as it was recorded.
- **Which versions are available:** the installed catalog and the earlier versions
  shipped with it (`detect/catalog.v1.yaml`, ...). `--catalog FILE` (repeatable) adds a
  version or replaces one, for instance to see what a changed rule would have raised.
  Each file given is printed with its version and SHA-256. The default (for a ledger
  with no `detections` records) stays the newest available version.
- **Steps that raised nothing** have no `detections` record, so no version of their
  own.
  - **Which version is used:** each takes the version of the nearest `detections`
    record before it; steps before the first such record take the first one's version.
  - **Cross-checking:** each such step is also checked under every other available
    version it could have run under. That is any version between the records either
    side of it, from the oldest available before the first record, or up to the newest
    available after the last record, assuming a node's catalog version only rises (a
    recorded version that goes down is printed as a note). One shadow engine per such
    version replays the whole ledger alongside, from its first step, so the time stays
    linear in the ledger. A shadow's history is that version's from the start, not the
    history of a node upgraded partway through.
  - **Disagreement:** if any of those versions gives another result, the ledger cannot
    tell which catalog was in force. The step is `catalog_ambiguous` and the run does
    not pass. Steps between two records of one version are never ambiguous.
  - **Older ledgers:** a ledger recorded under an older catalog than the newest
    available (a v1 ledger replayed with a v2 install, say) is often ambiguous after
    its last `detections` record, because the node may have been upgraded there. The
    ledger has no record of when the node loaded its catalog, so this cannot be settled
    from the ledger alone.
  - **Limits of the cross-check:** it compares each candidate version run from the
    first step, not every possible upgrade point. A rule that keeps its own state (the
    delegation fan-out rule, whose next alert needs twice the delegates of its last one)
    can therefore raise nothing in a shadow at a step where a node upgraded just before
    would have raised it. That step passes. Likewise, an honest ledger that spans an
    upgrade can show a `mismatch` (never a pass) at the first recorded step under the
    new version when the replay could not rebuild that rule's state.
- **Restarts:** a node's in-memory state (call rates, delegation state, the in-memory
  graph) starts empty after a restart, and the ledger does not record restarts. A
  finding a restart prevented shows as a `mismatch`, never as a pass.

The report's `reproduced` covers the steps only. `anchored` says whether the ledger
ends exactly at its pinned head. Read both (or the exit code) before trusting a copy.

**What a ledger cannot reproduce.** The ledger holds minimized events, so a finding
that needed plaintext cannot be re-derived. That covers credential patterns
(`secret_in_content`) and anything only the tier-3 judge raised. Such findings are
listed per step as `recorded_only`; the signed record is the evidence for them.
- **Their effect is still replayed:** a recorded high finding the replay cannot
  re-derive (plaintext or judge) flags its agent as it did on the node, so a later
  cascade still reproduces. A finding the replay can re-derive flags the agent only if
  the replay raises it at high severity too, so a changed rule cannot hide behind the
  record.
- **Judge findings:** where the judge contributed to a finding, the recorded severity
  may be higher than the replay's, never lower. A signal the node had only from the
  judge, which the replay's own rules now raise, is a `mismatch`.
- **Graph window:** the replay graph is in-memory with the default bounds. On a node
  that used a shared Memgraph, a cascade through sessions older than that window
  shows as a `mismatch` rather than being hidden.
- **Not replayed:** `check` records (the broker's pre-decision hold check). They are
  tier-1 answers about a step that is then recorded from the feed, and that step is
  replayed.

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
including one that did not act, with each step's outcome. `GET /v1/responses`
also answers `contained` (the classes this node froze and has not released),
`owed` (freezes still to be made after a broker failure) and `containment_link`. A step pulled from a
feed runs them too: containment after the fact is still containment.

| Action | What it does |
| --- | --- |
| `alert` | outcome `alerted`, or `below_threshold` when the step's detections were under `AGENTXDR_ALERT_THRESHOLD` |
| `rollback` | retires, at the memory governance bridge, exactly the memory ids a poisoned `memory_write` step names (see [Memory rollback](#memory-rollback)); reversible with one undo |
| `contain` | freezes the acting agent's **class** at the broker (`POST /v1/freeze` with `agent_class`) |

**Why the class, not the instance.** The broker binds a key to an agent class
(the class's `identities` in its policy). The `agent_instance` in a request is
a name the agent writes in its own proof, and the broker does not check it
against the key. Freezing by instance would let any bound agent name another
agent's instance and get that one frozen, and would let a frozen agent carry on
under a new instance name. A class freeze is what the broker can prove: the
caller held a key bound to that class. It stops every instance of the class.
The record keeps the instance the caller named (`agent_instance`) for the
analyst.

This holds when each identity binding (a `did:key`, a SPIFFE ID) is listed
under one class only in the broker's policy: a key bound to two classes can
claim either, and so get either frozen. The broker's freeze is a hard deny
even for a class it only observes (`mode: observe`).

**Only deterministic evidence about a broker-verified step freezes anything.**

- The step must come from the broker's decision feed, with a caller the
  broker bound to its class. A step posted to `/v1/ingest/otel` or
  `/v1/ingest/router` names its agent in the request body, and nothing checks
  that name, so it is never contained (`skipped`, `why:
  identity_not_verified`), whatever its `source` says. Also skipped: a caller
  the broker recorded as unverified or unbound, or with no class
  (`unattributable_identity`), and a class longer than the broker accepts
  (`identity_too_long`).
- The playbook's signal must have been raised by tier 1 on that step (sink
  trust × sensitivity, scope, provenance; the detection's `tiers` include 1).
  Tier 2 and 3 rest on session state and judge input that any ingest caller can
  feed (an asserted delegation, another agent's flag), so they record
  `skipped` with `evidence_not_deterministic`.

`contain` acts only when all three hold: `AGENTXDR_MODE=enforce`,
`AGENTXDR_BROKER_URL`, and `AGENTXDR_BROKER_CONTAIN_TOKEN`. Otherwise its
outcome is `not_acted` with `why` (`shadow`, `no_broker_link`), so a standalone
node is alert-only and its records show what enforce mode with a broker would
have done. Other outcomes: `contained` (with the broker's record id; every
offence calls the broker again, since its freeze is idempotent and someone may
have unfrozen the class there) and `failed` (broker error or error status;
recorded, ingest goes on, health check `containment` turns `degraded`). When the
broker answered 403, the record also carries `refused` and the health detail
names it: `broker refused (403 step-up required): the contain token must be a
responder-only token; re-mint it at the broker with role responder`, or `broker
refused (403): the contain token lacks the role for this call`. The broker's own
text is never copied.

The freeze call runs inside ingest, so a broker that does not answer stalls
ingest for up to its 3 s timeout; after a failure the link backs off for 30 s,
so that stall happens at most once per window. A freeze that failed or fell in
the window is owed (`failed` with `pending: true`; `broker_backoff` inside the
window): it is retried after the window on a later ingest, up to 5 per ingest,
each as its own `response` record with `retry: true`, and only in enforce mode
(a node restarted in shadow keeps what it owes but does not act). Owed freezes
are rebuilt from the ledger at start, at most 1000 are kept (more are counted
as `pending_dropped`), and one whose playbook no longer contains after a
content change is dropped. The health detail shows how many classes are
contained and how many freezes are owed.

The containment token is separate from the feed token on purpose: the feed
needs only `auditor`, and the freeze needs a role that may freeze. On a broker
newer than 0.3.1, mint it with the broker's `responder` role (`aab token create
agentxdr-contain --roles responder`): it may freeze, and lift only freezes a
responder placed on a class nobody else had frozen, and it reads nothing. A
freeze an operator placed at the broker stays until an operator lifts it there.
On broker 0.3.1 and older there is no such role, and the token must carry the
whole `operator` role, which can also reload policy.

**Brokers after 0.4.0 need a responder-only contain token.** They require step-up
on `/v1/unfreeze` from any token that holds `operator` (only responder-only tokens
are exempt), and AgentXDR cannot send a step-up to the broker. With an `operator`
contain token, freezes still work but every release fails: `POST /v1/release`
answers 502 `unfreeze failed: broker refused (403 step-up required): the contain
token must be a responder-only token; re-mint it at the broker with role
responder`, the class stays frozen (and stays in `contained`), and health check
`containment` turns `degraded` with the same message. Re-mint the token with
`--roles responder` only, set `AGENTXDR_BROKER_CONTAIN_TOKEN`, restart, and
release again. An `operator` contain token works for both freeze and release only
on brokers 0.4.0 and older.

Actions run in order of force: `alert`, `rollback` (reversible), `contain`
(not). Defaults in version 3: `exfiltration` alerts and contains;
`memory_poisoning` alerts and rolls back the write it names
(`rollback-memory-poisoning`, formerly `alert-memory-poisoning`); every other
detection alerts only. `multi_agent_cascade` (PRD: "contain identity") stays
alert-only until the delegation graph keeps verified edges apart from asserted
ones; `runaway_loop` and `goal_drift` (PRD: "freeze session") until a loop
threshold or a judge verdict is trusted to freeze an identity on its own.

Release is a human's call: `POST /v1/release` (role `operator`, with step-up:
see [Step-up on destructive requests](#step-up-on-destructive-requests))
`{"agent_class": "...", "step_up": {"token": "...", "reason": "..."}}` unfreezes at the broker
(`POST /v1/unfreeze`), or cancels a freeze still owed, and writes a `response`
record naming the caller and the step-up reason (outcome `released` or `cancelled`). It only acts on
a class this node froze or owes (rebuilt from the ledger at start); a freeze
someone placed at the broker is lifted there. It answers 409 for a class this
node did not freeze or with no containment link, and 502 when the broker
refuses or cannot be reached (a 403 is named, as above). A failed release
writes no record. The broker keeps one frozen flag per class, not a
count: if someone also froze the class at the broker after this node did, this
release lifts that freeze too.

### Memory rollback

The `rollback` action (C2.4) calls the memory governance bridge's rollback API,
which comes from bulletproof-memory's rollback (OWASP Agent Memory Guard P2 item
15): `POST {AGENTXDR_MEMORY_URL}/memory/rollback` with header `x-api-key`. A
retire marks every copy of each named memory retired: it stays stored, and no
read path returns it. One undo restores exactly the same id set.

**Experimental, off by default.** The rollback runs only with
`AGENTXDR_MEMORY_ROLLBACK=experimental`; any other value, or unset, leaves it off.
Off, the `rollback` action records `not_acted` with `why` `memory_rollback_off`, owed
retires are kept but not sent, and `POST /v1/memory/rollbacks/{rollback_id}/undo`
answers 409 (`memory rollback is off`), all without a bridge call. Existing
`response` and `memory_intent` records still replay at start, so nothing is lost:
`GET /v1/memory/rollbacks` still lists what is held and owed (read-only), and turning
the setting on later resumes from that state. Health check `memory_rollback` reads
`off`. See [known gaps](#memory-rollback-known-gaps) before turning it on.

**What a step must carry.** The memory ids the write stored, as `memory_ids`
in an event-router payload with `kind: memory_write` (or
`bulletproof.memory_ids`; OTel spans carry the attribute too, but no OTel
GenAI operation maps to a memory kind, so memory steps arrive as event-router
events): one id as a string, or a list of 1 to 1000 ids, each a
printable string of at most 128 characters with no surrounding spaces. A
malformed list is refused at ingest (422), never cut short: the rollback
retires exactly what the step named. The ids are kept on the step's signed
record (ids only, no content).

**Only the ids the write itself names are retired**, never a time window or a
source, so nothing a step did not name is swept in. The step must be a
`memory_write` read from a feed this node pulls (the event-router log at
`AGENTXDR_ROUTER_URL`), from an attributable identity (not `unknown`, not
`unverified:*`). Otherwise the step records `skipped` with `why`:
`not_a_write` (a `memory_read` that recalls a tainted write is evidence about
that write, and alerts only), `not_from_a_feed`, `unattributable_identity`,
`no_memory_ids`, or `restored_by_operator`.

**Why only from a feed:** on `POST /v1/ingest/*` the writer, the origin and the
memory ids are all whatever the ingest caller wrote, and the bridge retires by id
alone, so any holder of an ingest token could retire any memories it can name.
Such a step still raises `memory_poisoning` and alerts; it records `skipped` /
`not_from_a_feed`. A pulled feed is one the operator configured, so the ids are
trusted as far as that feed is.

**Restored ids stay restored:** ids an operator restored with an undo are left
out of any later rollback by this node (`restored_by_operator` counts them on the
step; when none is left the step records `skipped` / `restored_by_operator`). A
re-sent or repeated write is a new record, so a new request_id, and would
otherwise hide them again. This covers retires already owed when the undo came
(a retry sends only the ids not restored, and an owed retire with none left is
dropped and recorded `skipped`). The bridge may already have bound the owed
request_id to the wider id set, so a narrowed retry never reuses it: the rest
goes under `agentxdr:<step record id>~<digest of the ids>`, and the record names
the request_id it `replaces`. Only a retire whose outcome at the bridge is known is
re-issued that way (`state` `intended`: never sent; `answered`: the bridge named
its rollback). A retire that was sent and never answered (`state` `sent`) may have
retired ids under a rollback this node has not heard of, so it first goes again
under its own request_id with only the ids not restored: a request_id the bridge
had bound answers `RequestConflict` naming that rollback, which the step records as
`reconciled` (with `rollback_id` and the ids it holds, now undoable here; the probe
retires nothing), and the rest is then re-issued as above; a request_id the bridge
never bound is simply that retire. It also covers an undo answered `already_undone`,
including one whose earlier answer was lost (the ids that rollback held count as
restored). The step's `target.ids` is the id set sent to the bridge, so a retry
after a restart sends the same request. Ids are compared in the bridge's spelling
(lower-case UUIDs, integers without leading zeros). The check, the retire and its
record are one step under the memory lock, so an undo lands wholly before or
after them. The set is rebuilt from the signed records at start.
With those met, `rollback` acts only when all four hold: `AGENTXDR_MEMORY_ROLLBACK=experimental`,
`AGENTXDR_MODE=enforce`, `AGENTXDR_MEMORY_URL` and `AGENTXDR_MEMORY_KEY`. Otherwise it records `not_acted` with
`why` (`memory_rollback_off`, `shadow`, `no_memory_link`) and makes no call, so a node with no memory
bridge configured never calls one.

Each retire sends `predicate: {"ids": [...]}`, `max` = the number of ids,
`actor: agentxdr:playbook/<playbook id>`, a reason naming the step's record id,
and `request_id: agentxdr:<step record id>`. The bridge binds a request_id to its
predicate, so every retry of one incident continues the same rollback.

| Outcome | When | Recorded |
| --- | --- | --- |
| `rolled_back` | the bridge retired the ids | `rollback_id`, `retired`, `copies`, `still_superseded`, `audit_recorded`; `replayed` on a retry; `incomplete` (owed once more, same request_id) when the bridge found copies still live |
| `no_match` | none of the ids was live (already retired, superseded or unknown) | nothing to undo |
| `reconciled` | a retry of a retire sent with no answer found the rollback the bridge had made for its request_id | `rollback_id`, `retired` (the ids it holds, read from the bridge); when that read fails or answers no usable list (not a list; empty; an entry that is not an id or is listed twice; an id the retire did not name; a missing or other `rollback_id`; a `count` that is not the number of ids listed), `retired` is empty and `retired_unconfirmed: true` with `candidate_ids` (the ids the retire named; the held listing shows `retired_unconfirmed` too): they hold back an overlapping retire while an undo of it is unresolved. Only the bridge's own `restored` list marks one restored: if an undo finds the rollback already undone, its candidates are not counted as restored, so a waiting retire of one is sent then (and recorded, and can be undone again). A refusal of that read is not shown on health; the step's `refused` shows it. Held and undoable here |
| `failed`, `pending: true` | `undo_unresolved` (an undo of a rollback holding some of these ids has no known outcome: not sent), a network error, a timeout, a 5xx, `Partial` (a store error part-way: `rollback_id`, `retired_so_far`, `copies`), or a 200 that is neither a rollback nor the bridge's no-match (`ValueError`; a malformed undo answer likewise leaves the rollback held) | owed, retried with the same request_id |
| `failed`, `pending: false` | a 4xx: `TooMany`, `ScanIncomplete`, `RequestConflict` (that request_id was used with another predicate), an invalid body (`http_400`), a refused key (`http_401`, with `refused`), or a 403 `AccessDenied` from the bridge's access policy (with `refused`; the 500 the bridge answers when its access check fails is `http_500` and owed) | permanent; the bridge retired nothing |

The record names the bridge's error (`error`: one of its error names, or
`http_<status>`), never its message text. A refused key turns health check
`memory_rollback` `degraded` with `memory bridge refused the key: AGENTXDR_MEMORY_KEY
is missing or wrong`. A 403 `AccessDenied` (the bridge knows the key, but its access
policy denies the call) reads `memory bridge refused the call: the principal of
AGENTXDR_MEMORY_KEY has no rollback grant (grant it read and rollback in the bridge's
access policy)` when the bridge's reason is the missing `rollback` grant, and otherwise
(a principal limited to projects, a broker check, a policy that denies everything)
`memory bridge refused the call: its access policy denied the principal of
AGENTXDR_MEMORY_KEY (check its rollback grant, its project limits and any broker
check)`. A rollback failure never fails ingest.

Owed retires work like owed freezes: the call has a 5 s timeout, a failure
backs the link off for 30 s (retires in the window are owed with
`memory_backoff`), and after the window a later ingest retries up to 5, each as
its own `response` record with `retry: true`, in enforce mode only. An owed step
names its `state`: `intended` (never sent), `sent` (it may have reached the bridge;
no answer says what it did) or `answered` (the bridge named its rollback).
**Write-ahead intent:** before a request_id first goes to the bridge, the node signs
a `memory_intent` record (the request_id, the playbook, the step record id and the
exact ids). If the node stops after the bridge committed the retire but before the
step's `response` record, the intent is rebuilt at start as owed and `sent`, and the
retry resends the same request_id and ids: the bridge answers a request_id it bound
with the same rollback, which is then held and undoable here. They are
rebuilt from the ledger at start, capped at 1000 (`rollback_pending_dropped`
counts the rest), and dropped when their playbook no longer rolls back. A part-way
rollback can be undone at once; a retry with the same request_id finishes it
under the same `rollback_id`.

**Undo is a human's call.** `GET /v1/memory/rollbacks` (any reader) lists the
rollbacks this node made and has not undone (`held`) and the retires it still
owes (`owed`); the console shows them under Responses with an Undo button.
`POST /v1/memory/rollbacks/{rollback_id}/undo` (role `operator`, with
step-up: `{"step_up": {"token": "...", "reason": "..."}}`) restores the
rollback's id set at the bridge (actor `agentxdr:<token name>`) and writes a
signed `response` with action `undo`: outcome `undone` (with `restored`),
`already_undone` (the bridge answered 404: it was undone elsewhere), or `failed`
(recorded, and answered 502). A failed undo whose outcome is not known (a timeout,
a transport error, a 5xx, an answer that does not parse; not a 4xx, which restored
nothing) may still have restored the ids, so until an undo of that rollback is
answered (`undone`, or `already_undone`, which counts its ids as restored) no owed
or new retire overlapping its ids is sent: owed ones wait unrecorded, a new one is
recorded `failed` / `undo_unresolved` and owed. Retry the undo to settle it; this
state is rebuilt from the signed undo records at start. Every undo that reaches the bridge is signed. Only
a rollback this node recorded may be undone here (rebuilt from the ledger at
start); others answer 409, as does a second undo (`already undone by this node`)
or a node with the rollback off or no memory link. Those 409 refusals call nothing and write no
record. An undo also cancels any retry still owed for the step that started that
rollback (matched by the rollback id and by that step, so an order rebuilt after
a restart is cancelled too), which would otherwise retire the restored memories
again.

Limits: undo restores the id set the bridge recorded for that rollback, and a
memory the bridge copied under a new id since is restored under that id (the
bridge's own limit). A memory the retired one had superseded stays hidden
(`still_superseded`) until it is restored at the bridge. The bridge key can
retire and restore any memory, and the actor a retire or undo names is
asserted by its holder: the bridge records it, it does not prove it. Retires
are by id only; AgentXDR has no time-window or source rollback.

#### The bridge key and its grant

bulletproof-memory's bridge checks each request's principal (its per-principal
access, OWASP Agent Memory Guard P2 item 16): retire and undo need the `rollback`
grant, `get` and `list` need `read`. Without an access policy the bridge knows only
its operator key (`GOVERNANCE_API_KEY`, every grant), which works as
`AGENTXDR_MEMORY_KEY` but gives AgentXDR more than it needs. With one, give AgentXDR
its own principal and key, holding only what the rollback uses:

```json
{ "version": 1, "name": "memory", "stdio_principal": "local",
  "principals": {
    "local": { "description": "The stdio session: copy its grants from BPM_ACCESS_DEFAULT", "grants": ["admin"] },
    "agentxdr": { "description": "AgentXDR's rollback playbook",
                  "grants": ["read", "rollback"], "key_env": "BPM_AGENTXDR_BRIDGE_KEY" } } }
```

If the bridge already has a policy file, add only the `agentxdr` principal to it. If
it has none, the file you add replaces the built-in defaults: a stdio principal the
file does not define is refused everything. Define the one your stdio sessions run as
(`BPM_PRINCIPAL`, else `local`) with the grants they have today, which is the role in
`BPM_ACCESS_DEFAULT`: `admin` when it is unset (as in the example), `agent` if you set
it to `agent`. Copying `admin` over a deployment that uses `agent` would widen the
stdio session's grants. Generate
one secret of 32 characters or more, not shared with another principal, and set it
in both places: as `BPM_AGENTXDR_BRIDGE_KEY` in the memory server's environment and
as `AGENTXDR_MEMORY_KEY` on AgentXDR. The memory server reads the file named by
`BPM_ACCESS_POLICY` (its path as the server sees it) at start, so set that and
restart it. Do not limit the principal to `projects`:
rollback has no project scope, so a project-limited principal is refused. A key the
policy denies (for example an `agent` principal, which holds read and write only) is
refused with a 403 `AccessDenied`: the step records `failed` / `AccessDenied` with the
fixed `refused` message above, nothing is retired, and it is not retried. With the
bridge's broker check on (`BPM_AUTHZ=broker`) the bridge also needs an
`X-AAB-Principal` header, which AgentXDR does not send yet, so the bridge refuses the
rollback (fail closed, with the general access-policy message).

**End to end.** `scripts/memory-rollback-e2e.sh` (CI job `memory-rollback-e2e`)
starts a throwaway stack (Qdrant, an embedding stub, and a memory server image you
name in `MEMORY_IMAGE`, with an access policy of four principals) and runs
`tests/test_memory_rollback_e2e.py`: a planted poisoned memory, named by a
`memory_write` on the routing log the node pulls, is retired by the playbook and no
longer recalled while the memory beside it still is; the operator's undo restores
it to recall. Negative controls: a key with `read` only, an `agent` key and a
project-limited key with the grant are refused once, not retried, and the memory
stays recalled; shadow mode and the rollback switch left off send the bridge
nothing. The script removes only the containers it started.

#### Memory rollback: known gaps

Exactly-once rollback across a crash or a lost bridge reply is not yet guaranteed
end to end, which is why the rollback is experimental and off by default. The
write-ahead intent, the reconciling probe and the `undo_unresolved` hold narrow
the window but do not close every interleaving of a node crash, a lost retire or
undo reply, and an operator undo. See the exactly-once rollback design issue, #19.
When a reconciled rollback's ids could not be read from the bridge (its candidates)
and an undo of it is then answered already undone, the candidates are not counted
as restored (the rollback may never have held them, and one may still be live and
poisoned), so a retire of one that was waiting is sent: it can hide again a memory
that undo restored. It is recorded like any rollback and can be undone again. This
node fails toward retiring there; "restored ids stay restored" holds for the ids
an undo or the bridge confirmed.
Two such cases leave a rollback the bridge made for a first attempt neither held
nor owed here; find it with the bridge's `list` operation (its `retired_by` names
the playbook) and undo it there. First, a retire whose answer was lost and whose
retry is then refused for good (the key lost its grant, a 401 or 403) is dropped,
not owed. Second, a reconciling probe that itself times out leaves the retire owed
with the narrowed ids, and a later retry that needs no more narrowing sends it as a
plain retire, which does not learn that rollback.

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

### Verdicts on held steps (human step-up)

A step the broker held waits for a person. When the broker's hold check is
wired and this node holds a call that policy would allow, the broker answers
`escalate` with an `escalation_id`. A person with the broker's `approver` role
approves or rejects it there (`POST /v1/escalations/{id}/approve` or
`/reject`). The agent then re-submits the same call with
`context.approval_id`: an approved one is allowed once, a rejected one is
refused. AgentXDR approves nothing and needs no extra broker route or token.

The broker writes each verdict as a signed `control` record, and this node
reads it from the same broker feed (`AGENTXDR_BROKER_URL`, `auditor` token).
It signs it into its own ledger as a `verdict` record: approved or rejected,
the escalation and decision ids, the person (the broker token's name), their
note, the broker record's id and seq, and the broker's `signer` and `signature`.
This node does not verify that signature (no broker key is configured here), so
it records what the feed returned: point `AGENTXDR_BROKER_URL` at the broker
itself, over TLS or a trusted network. The verdict is linked to the `check` and
`hold` records this node wrote when it held that decision (`check_record_id`,
`hold_record_id`; both null for an escalation that was not one of this node's
holds, such as a policy escalation). The link is the earliest check for that
decision id, which is the broker's own: any `ingest` token can post a later
check naming the same id, so later ones are only counted (`check_candidates`
above 1 is worth a look), and each `check` record names the token that made it
(`caller`). `GET /v1/verdicts` (auditor, analyst or operator)
lists them. A hold with no `verdict` record is still waiting, or was never
decided. Each broker record is recorded once, also after a crash makes the feed
re-read a page, within one node process (run one process per data directory). A
malformed one is skipped, counted and logged with its broker seq. `GET /v1/stats` counts
`verdict_approved` and `verdict_rejected`, and the broker feed's `verdicts`.

## Rollout

Start in `shadow`, the default. Shadow mode records what enforce mode would do and
does none of it:

- Detections and alerts are the same in both modes.
- Every ingest answer is `allow`. `would_hold` and `reasons` show what enforce mode would
  have held; each such inline step gets a signed `hold` record (`GET /v1/holds`), counted
  as `would_hold` in `GET /v1/stats` (`feed_would_hold` for steps pulled from a feed).
- A freeze or memory rollback that enforce mode would have sent records `outcome:
  not_acted` with `why` including `shadow` (`GET /v1/responses`), and no freeze or
  rollback request is sent (the feeds are still read, and an operator can still release
  or undo an earlier action).

Before switching, read that record: go through `GET /v1/holds` by reason and the
`not_acted` steps in `GET /v1/responses`, and check each against what the agent was
doing. Set `AGENTXDR_MODE=enforce` once the false positives are acceptable for every
reason that would hold. The mode is node-wide (there is no per-reason or per-consequence
switch), so a reason you are not ready to enforce means staying in shadow. After the
change, check the `mode` that `/health` reports. Keep a node with business units in
shadow (see [Tenants](#tenants-business-units)): in enforce mode a business unit's held
steps are never released, because verdicts come only from the default tenant's broker
feed.

## Siblings

AgentXDR runs alone: with none of the settings below set it ingests over its own API,
keeps its graph in memory, and alerts on its API and console. Each sibling is optional
and adds one thing:

| Sibling | Setting | Adds |
| --- | --- | --- |
| authz-broker | `AGENTXDR_BROKER_URL`, `_TOKEN`, `_CONTAIN_TOKEN` | the decision feed, containment, verdicts (the broker's hold check calls `POST /v1/check` with an ingest token, and needs none of these) |
| event-router | `AGENTXDR_ROUTER_URL`, `_TOKEN` | the routing-log feed |
| bulletproof-memory | `AGENTXDR_MEMORY_URL`, `_KEY`, `_ROLLBACK` | memory rollback |
| Memgraph | `AGENTXDR_MEMGRAPH_URI`, `_USER`, `_PASSWORD` (the `memgraph` extra) | a shared correlation graph |
| Ollama | `AGENTXDR_JUDGE_URL`, `_MODEL`, `_TIMEOUT_S` | the tier-3 judge |

The alert webhook (`AGENTXDR_ALERT_WEBHOOK`, `_TOKEN`) and the SIEM export
(`AGENTXDR_SIEM_*`) are outbound settings of the same kind.

CI proves the alone case: the `zero-siblings` job runs the whole suite through
`scripts/zero-siblings.sh`, in a network namespace with only loopback.
`tests/conftest.py` stops the run if any of these settings (or the webhook, SIEM or feed
interval setting, or a sibling test gate) is present, if the broker's or Memgraph's
Python package is importable, if an interface besides loopback is up or the kernel has a
route off the host, or if a sibling's default port answers on loopback. The tests that
need a sibling (`test_contain_e2e.py`, `test_memory_rollback_e2e.py`, `test_memgraph.py`)
must be skipped with a reason; one that runs without its sibling fails the job. The
`contain-e2e` and `memory-rollback-e2e` jobs run the first two against a real broker and
memory stack; `test_memgraph.py` needs a disposable Memgraph you supply
(`AGENTXDR_TEST_MEMGRAPH_URI`, see the module's docstring).
