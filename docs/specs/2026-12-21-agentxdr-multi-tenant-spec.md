# AgentXDR multi-tenant (business-unit) deployment — spec (C3.3)

Status: implemented (Phase 3), released in 0.5.0. Decision DEC-08: single-tenant first,
multi-tenant in Phase 3.

## Goal

One AgentXDR node serves several business units (tenants). A tenant's sessions,
alerts, triage, cases, holds, responses and ledger can be read and written only by
tokens of that tenant. A node whose tokens name no tenant behaves exactly as before.

Done check: `tests/test_tenancy.py` — tenant A cannot read tenant B's sessions, alerts
or ledger through any API.

## Model

- **Tenant id**: 1 to 32 lower-case letters, digits and inner single hyphens
  (`finance`, `bu-emea`). `default` is the default tenant. Validated wherever it enters
  (tokens file, `add_token`, CLI), since it names a folder and a Memgraph label.
- **Where the tenant comes from**: only the authenticated bearer token. Each
  `tokens.yaml` entry may carry `tenant:`; without it the token belongs to `default`.
  No header, query or body field selects a tenant; any such value is ignored. Token
  names stay unique across the whole file, and one token hash may not appear under
  entries of two tenants (within one tenant such a file loads as before).
- **Per-token state** (console record coalescing, the triage and case rate limits) is
  keyed by the whole token entry (name, hash, roles, tenant), so a name moved to another
  tenant starts afresh.
- **One plane per tenant** (`server.Tenants`). Each tenant's `Plane` has its own
  ledger, privacy (HMAC) key, correlation graph, detection engine state and counters,
  alerter, judge client, SIEM exporter (its own queues and counters, so one tenant
  cannot fill another's), playbook runner, triage and cases. Every `/v1` route takes its plane from
  the `scoped()` dependency (`Scope.caller`, `Scope.plane`), which resolves the
  caller's token, checks its role, and picks `Tenants.plane_for(caller)`. The default
  tenant's plane is the only one the node itself uses directly (node key, feeds).
  Shutdown closes every plane's SIEM exporter and Memgraph driver.
- **Shared by all tenants**: the node signing key (every ledger verifies with the one
  key published at `/.well-known/agentxdr-node.json`), the SIEM and judge settings, the
  detection catalog and playbooks, the mode.
- **Default tenant only**: the broker and event-router feeds, containment at the
  broker, the memory rollback, and verdicts from the broker feed. A business unit
  ingests over HTTP; since containment and rollback act only on steps from those
  feeds, a business unit is alert-and-case only in this release. The mode is
  node-wide: on an enforce-mode node a business unit's `POST /v1/check` and inline ingest
  still answer and record `hold`, but nothing resolves those holds (verdicts come only
  from the broker feed), so a node with business units should run in shadow mode, or
  treat their holds as alerts; `serve` prints a warning when it starts in enforce mode
  with a business unit.
- **The alert webhook is the default tenant's**: it is the operator's channel and may
  be an event-router this node pulls, so a business unit's alert sent there could come
  back into the default tenant's ledger. A business unit's alerts are not sent to it;
  they reach its own SIEM exporter (tagged with its tenant) and its API.

## Storage

| Tenant | Ledger | Privacy key | Feed cursors |
| --- | --- | --- | --- |
| `default` | `<data dir>/ledger.db` (unchanged) | `<data dir>/privacy.key` | `<data dir>/feeds.json` |
| `t` | `<data dir>/tenants/t/ledger.db` | `<data dir>/tenants/t/privacy.key` | none |

`<data dir>/tenants` and each tenant folder are made 0700 when the node starts (for
each tenant the tokens file names), whether new or already there. A tenant folder,
ledger or privacy key that is a symbolic link, resolves outside
`<data dir>/tenants/<id>`, or (with `AGENTXDR_STATE_ROOT`) lies off the state root is
refused at start and by `verify-ledger --tenant`. A tenant's ledger or privacy key with
more than one hard link (another name for it exists anywhere: another tenant's file, a
renamed or nested copy, the node key) is refused before anything is opened, at start and
by `verify-ledger --tenant`. A unit's ledger begins with a signed `ledger_owner` record that names
the unit; a ledger that names another tenant, there or in an alert, is refused by both. A new default
ledger begins with one too; one from 0.4.x has none, and nothing is added to it. On a node
whose tokens name a business unit, the default
tenant's ledger and key are held to the same rule and may not be symbolic links (checked
first, before any tenant folder is created, and again when a first business unit is
admitted after start); a single-tenant node is unchanged, `verify-ledger` included (it
decides from the tokens as `serve` does). The folder, ledger and key must also not be the
same file as the default tenant's or any tenant folder's (which catches a bind mount,
where the link count does not rise). SQLite's `-wal`, `-shm` and `-journal` side files
are held to the symbolic-link and hard-link rules too. A shared Memgraph
keeps the default tenant's labels (`AgentDRAgent`, …) and gives tenant `t` the prefix
`AgentDRT_<t with - as _>_`, so no query of one tenant matches, merges into or
traverses another's nodes.

## API behaviour

- Every `/v1` read answers from the caller's tenant only: feed, records, alerts,
  holds, verdicts, responses, memory rollbacks, cases and their exports, stats, the
  ledger export and verify.
- Another tenant's id (record, alert, case, session, rollback, agent class) answers
  exactly as an id that exists nowhere: same status and body (404 for records and
  cases, 404 `nothing was recorded` for triage and case links, 409 for release and
  undo). Nothing is written to any ledger by such a call.
- `GET /v1/whoami` and `POST /v1/console/signin` add `tenant` for a business unit's
  token; the console shows a `tenant: <id>` pill. The sign-in record lands in that
  tenant's ledger.
- `GET /v1/stats` for a business unit adds `tenant`, shows its own SIEM counters and
  shows an empty `feeds` block (the feeds are the default tenant's).
- A business unit's alert payload carries `tenant`; the OTLP log (`agentxdr.tenant`
  attribute) and the syslog structured data (`tenant=`) carry it too.
- `GET /health` stays public and node-wide. With tenants it carries no counts (no
  record, class or rollback numbers, which would describe the default tenant), shows
  each per-tenant dependency (judge, SIEM) as its worst tenant's, and adds one
  `tenant_ledgers` line (`all readable`, or how many are not). It names no tenant.
- A business unit's case export prints the `verify-case` command with
  `--ledger <data dir>/tenants/<id>/ledger.db`.
- The default tenant's answers keep their single-tenant shape (no `tenant` field).

## CLI

- `agentxdr token create --name N --role R [--tenant T]`
- `agentxdr verify-ledger [--tenant T]` (refuses a tenant with no ledger instead of
  reporting an empty one intact)
- `agentxdr replay` and `verify-case` take a tenant ledger with `--ledger
  <data dir>/tenants/T/ledger.db`.

## Tests and negative controls

`tests/test_tenancy.py` seeds three tenants (default, `acme`, `globex-emea`) with
sessions, alerts, triage, a case and console records. Structural check: every route in
`app.routes` (including mounts and websockets, listed without methods) is either on a
short public list or a `/v1` route that takes `scoped()` and answers 401 without a
token. Then it sweeps EVERY route as each tenant:

1. no answer holds another tenant's marker, record id or record hash (anything the
   request itself sent is removed first);
2. a probe naming another tenant's id answers 403, 404 or 409, exactly as the same
   probe with an id that exists nowhere (status, body and headers but the date and
   length: the existence oracle), and records nothing in the caller's own ledger;
3. no call adds a record to another tenant's ledger;
4. non-vacuity: each tenant sees its own feed, alerts, cases and ledger export, every
   plain GET answers 200, and business units are named in whoami, stats and sign-in.

5. aggregates: no plain GET answer to one tenant changes while the other tenants
   ingest and open cases (a count or size carries no marker).

A GET route without path parameters whose only query parameters (its dependencies'
included) are `limit` and `include_console` is probed automatically; any other route
needs a `PROBES` entry or the sweep fails (the alerts and cases lists are probed with
each status filter), and a registered probe set must send every extra query parameter
its route reads. The unknown-id comparison swaps ids in paths, bodies and queries. A second sweep runs with the default tenant's node
links on and holding a contained class, a memory rollback and a verdict, and checks
that no business unit can release that class or undo that rollback. Other tests cover
per-tenant correlation over HTTP ingest (a flagged agent in one tenant is no cascade
parent in another), each plane's Memgraph prefix, per-tenant SIEM counters, the
webhook staying the default tenant's (a business unit's alert is never queued for it),
duplicate token hashes, symlinked and hard-linked tenant state (the default
tenant's and a retired tenant's included, and in `verify-ledger`), 0700 on existing
folders, and counts-free health. Browser
tests sign one tenant out and another in on the same page and find nothing of the first,
in the page or hidden in it (no panel keeps even a count); check that a case export
answering after sign-out is not saved (with a positive control that the same export
answering in time is); and that a late 401 to the first tenant's triage neither signs out
the second nor shows them anything.

In-suite negative controls: one shared plane (scoping reverted) fails on the feed,
alerts, cases, records, case export and ledger export routes; a new route that reads
the default plane fails; a new route without a probe fails; a GET route taking an id
in its query needs a probe; a route that leaks only the default ledger's size fails
the structural and aggregate checks; a mount fails the structural check; a refusal
that records something fails; a GET whose id filter comes from a dependency needs a
probe; a route that answers 403 for a foreign id and 404 for an unknown one fails the
existence oracle; a registered probe set that never sends a route's id query parameter
fails. The browser tests fail against the previous rounds' consoles (without the full
sign-out reset, the export guard, or the session guard on late answers).

## Not in this release

- Per-tenant broker or router feeds, containment and memory rollback.
- A cross-tenant (node-admin) read API: an operator reads another tenant's ledger on
  the host (`verify-ledger --tenant`, `replay --ledger`).
- Per-tenant SIEM destinations, webhooks, alert thresholds, catalogs or playbooks.
- Per-tenant signing keys.
