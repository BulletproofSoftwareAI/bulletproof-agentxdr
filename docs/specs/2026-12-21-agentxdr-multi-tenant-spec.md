# AgentXDR multi-tenant (business-unit) deployment — spec (C3.3)

Status: implemented (Phase 3, unreleased). Decision DEC-08: single-tenant first,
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
  names stay unique across the whole file.
- **One plane per tenant** (`server.Tenants`). Each tenant's `Plane` has its own
  ledger, privacy (HMAC) key, correlation graph, detection engine state and counters,
  alerter, playbook runner, triage and cases. Every `/v1` route takes its plane from
  the `scoped()` dependency (`Scope.caller`, `Scope.plane`), which resolves the
  caller's token, checks its role, and picks `Tenants.plane_for(caller)`. The default
  tenant's plane is the only one the node itself uses directly (health, node key,
  feeds, SIEM shutdown).
- **Shared by all tenants**: the node signing key (every ledger verifies with the one
  key published at `/.well-known/agentxdr-node.json`), the SIEM exporter, the
  detection catalog and playbooks, the mode, the judge settings.
- **Default tenant only**: the broker and event-router feeds, containment at the
  broker, the memory rollback, and verdicts from the broker feed. A business unit
  ingests over HTTP; since containment and rollback act only on steps from those
  feeds, a business unit is alert-and-case only in this release.

## Storage

| Tenant | Ledger | Privacy key | Feed cursors |
| --- | --- | --- | --- |
| `default` | `<data dir>/ledger.db` (unchanged) | `<data dir>/privacy.key` | `<data dir>/feeds.json` |
| `t` | `<data dir>/tenants/t/ledger.db` | `<data dir>/tenants/t/privacy.key` | none |

Tenant folders are created 0700 when the node starts (for each tenant the tokens file
names). `AGENTXDR_STATE_ROOT` also checks `<data dir>/tenants`. A shared Memgraph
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
- `GET /v1/stats` for a business unit adds `tenant` and leaves out the node-wide SIEM
  counters and the default tenant's feeds.
- A business unit's alert payload carries `tenant`; the webhook payload, the OTLP log
  (`agentxdr.tenant` attribute) and the syslog structured data (`tenant=`) carry it too.
- `GET /health` stays public and node-wide; with tenants it adds one
  `tenant_ledgers` line (`all readable`, or how many are not) naming no tenant.
- The default tenant's answers keep their single-tenant shape (no `tenant` field).

## CLI

- `agentxdr token create --name N --role R [--tenant T]`
- `agentxdr verify-ledger [--tenant T]` (refuses a tenant with no ledger instead of
  reporting an empty one intact)
- `agentxdr replay` and `verify-case` take a tenant ledger with `--ledger
  <data dir>/tenants/T/ledger.db`.

## Tests and negative controls

`tests/test_tenancy.py` seeds three tenants (default, `acme`, `globex-emea`) with
sessions, alerts, triage, a case and console records, then sweeps EVERY route in
`app.routes` as each tenant:

1. no answer holds another tenant's marker, record id or record hash (anything the
   request itself sent is removed first);
2. a probe naming another tenant's id answers as the same probe with an id that exists
   nowhere (existence oracle), and is never accepted;
3. no call adds a record to another tenant's ledger;
4. non-vacuity: each tenant sees its own feed, alerts, cases and ledger export, every
   plain GET answers 200, and business units are named in whoami, stats and sign-in.

A GET route without path parameters is probed automatically; any other route needs a
`PROBES` entry or the sweep fails. A second sweep runs with the default tenant's node
links on and holding a contained class, a memory rollback and a verdict.

In-suite negative controls: one shared plane (scoping reverted) fails on the feed,
alerts, cases, records, case export and ledger export routes; a new route that reads
the default plane fails; a new route without a probe fails; a route that answers 403
for a foreign id and 404 for an unknown one fails the existence oracle.

Mutation runs (recorded in the PR): un-scoping each of the 29 scoped routes one at a
time fails the sweep for 27; the two survivors (`/v1/whoami`, `/v1/catalog`) read only
node-wide values (the mode, the catalog). Handing out the default plane from
`scoped()`, ignoring the tenant in `Tenants.plane_for`, storing every tenant in the
data folder, one Memgraph prefix for all, and ignoring the tokens file's `tenant` each
fail the tenancy tests.

## Not in this release

- Per-tenant broker or router feeds, containment and memory rollback.
- A cross-tenant (node-admin) read API: an operator reads another tenant's ledger on
  the host (`verify-ledger --tenant`, `replay --ledger`).
- Per-tenant SIEM destinations, alert thresholds, catalogs or playbooks.
- Per-tenant signing keys.
