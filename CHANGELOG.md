# Changelog

All notable changes to `bulletproof-agentxdr` are recorded here. The project follows
[Semantic Versioning](https://semver.org/). The version has one source,
`src/agentxdr/__init__.py` (`__version__`); `pyproject.toml` reads it.

## Unreleased

### Security

- The release workflow scans the arm64 image as well as the amd64 image before it pushes either one. A fixable HIGH or
  CRITICAL vulnerability in either stops the release. Before, only amd64 was scanned.

## 0.5.3 — 2027-01-01 — what the response phase does, and a clear error for an unreadable tokens file

### Changed

- **Memory rollback is no longer planned.** The documents promised it for later; they now say what the node does:
  it records a memory write sourced from tool content as a medium detection, below the default alert threshold (high), raises an
  alert when that content is read again (high), and changes nothing in a memory server. The node behaves as before, except that
  its messages say "not available" and no longer "not available in this version".
- The roadmap in `docs/PRD.md` marks phases 0 to 3 as shipped and describes what was built. Phase 2 is off by default: a hold or
  a freeze needs enforce mode. The documents no longer say that AgentXDR revokes a token or quarantines an identity: it freezes an
  agent class at the broker.
- The catalog's response hint for memory poisoning says what to do today. The hint is display text, so the catalog version stays 2.
- **New overview picture, briefing and slide deck.** They describe 0.5.2 (before: 0.4.5). The video is still the one for 0.4.5.

### Fixed

- `agentxdr serve` refuses a tokens file that cannot be looked at, for example in a folder the node may not open, in one
  line. On Python 3.11 and 3.12 it ended in a traceback; 3.14 took the file as absent. `agentxdr init node` now names the
  tokens file in that case; it blamed the node's keys or the ledger.

## 0.5.2 — 2026-12-29 — a damaged response record, and a ledger without its node key

### Before you upgrade

- **Old names in `.env` that the standalone compose file used to hide now count.** If `.env` still has
  `AGENTDR_ALERT_THRESHOLD` or `AGENTDR_JUDGE_MODEL` and not the `AGENTXDR_` name, that value now applies.
  Until now `high` and `llama3.2` were used without a word.
- **Your own image with Memgraph:** the compose file now also keeps the old `AGENTDR_MEMGRAPH_URI` empty. If you set
  it in `.env`, set `AGENTXDR_MEMGRAPH_URI` in `compose.override.yaml` instead. Otherwise the node starts with its
  graph in memory.
- **`AGENTXDR_FEED_INTERVAL_S` and `AGENTXDR_JUDGE_TIMEOUT_S`** no longer accept `nan`, `inf` or a negative number.
  The node says so and does not start; `install.sh` says so before it replaces a running node.
- **`GET /v1/playbooks` has no `memory_link` any more**, since memory rollback is not available.
- **A node whose `node.key` was replaced at some time** leaves out the response records from before that, and says so at
  each start: freezes owed in them are not sent, and classes contained in them are not listed. Compare with the broker.
  With business units, such a node does not start as long as the last record of the default ledger is from before the
  replacement (`chain is broken at record`); this is not new.

### Fixed

- `install.sh` asks the new version whether every state file is on the data volume before it replaces a running node.
  A file that links off the volume, or a folder that is a mount of its own, was found only when the new node started.
- `install.sh` resolves a data path through folders that do not exist yet, and through links to them. Such a path was
  refused, or taken as written.
- `install.sh` says so when it cannot write its folder or `compose.yaml`, before it does anything.
- `install.sh` reads the mode lines of `.env` as Compose does: with and without `export` they are one setting, the last
  one counts, and a line inside a quoted value of several lines is not a setting.
- A tokens file that is broken or cannot be read, and a data folder whose path runs through a file, are one `error:`
  line and no longer a traceback. The line shows nothing of the file's content.
- A `feeds.json` that is JSON but not an object no longer stops the start; the feeds start from the beginning, as with
  any other unreadable file.
- A freeze owed in a response record that was altered is no longer sent to the broker after a start. The node leaves out
  each response record that does not carry its own valid signature, says so on stderr with the record numbers, and sends
  the other owed freezes as before. If more are then owed than the 1000 it keeps, it counts and names those it leaves out
  of that run. A record whose content cannot be read is named on stderr too, as unreadable.
  See "An altered response record" in `docs/OPERATIONS.md`.
- One record whose content cannot be read no longer makes `GET /v1/responses`, `/v1/alerts`, `/v1/holds` and
  `/v1/verdicts` answer 500. It is left out of the list; `verify-ledger` finds the damage.
- `serve` and `init node` no longer make a new `node.key` beside a ledger that holds records. They stop and say to restore
  the key from the same backup. The same when a ledger or a business unit's folder cannot be read. A first start, with no
  ledger or an empty one, makes the key as before. A different key is still not noticed at start: "Run" in
  `docs/OPERATIONS.md` has the check to run after a restore.
- Error lines about the alert threshold, the SIEM settings and Memgraph name the old `AGENTDR_` setting when that is the
  one that is set.
- Started as a Uvicorn factory (`agentxdr.server:build_app`), the node also logs its mode and warns about business units
  in enforce mode.

Memory rollback, which is still not available in this version (#18):

- A memory id that is not a decimal number or a UUID no longer makes the memory server refuse the whole retire. The other
  ids are retired, and the result names the ones left out in `unsupported_ids`. Such a step is still recorded and checked.
- A retire that was first sent from the retry queue gets its one follow-up when the bridge answers that it is incomplete.
- Undoing a rollback cancels only the retry owed for that rollback, not the narrower retire that replaced it.
- An undo answer with an entry that is not a memory id is a failed undo: the rollback stays held and can be undone again.
- After an undo that left some memories retired, the list and the console show how many, also after a restart.

### Changed

- CI checks that the built wheel holds every package file (`scripts/check-wheel.py`). Until now it looked for two.
- `media/system-overview.md` describes 0.5.1. The slide deck and the video still describe 0.4.5.
- The docs say that shadow is the default mode and not the only one, and that the Memgraph extra is installed from a
  checkout. (#41)
- The release pages on GitHub are filled from this file, and a pull request with a new version needs a dated section
  here. (#42)

### Tests

- The tenant sweep also sends ids in headers, cookies and keyed bodies. It fails for a route input no probe sends, for a
  route whose inputs it cannot see, and for a probe that does not reach its route. (#35)

## 0.5.1 — 2026-12-22 — the judge says what it did not see; decimal token counts

An update for every node with a judge (`AGENTXDR_JUDGE_URL`), and for senders that write token counts as decimals.
With a judge, read this first:

- You may see a new alert, `judge_incomplete`: `medium`, at most once an hour and after a restart. Agents with
  very long conversations cause it in ordinary use.
- The ledger gets one small `judge` record for each step that was not judged as a whole, that had broken characters
  replaced, or that the judge called benign while it named one of its four reasons. Small models do the last often, so
  expect more records with one. Only a step that was not judged as a whole counts for the alert.
- The node now asks Ollama for a context of 8,192 tokens. A model that runs with another context is loaded again,
  and may need more memory. On a small machine set `AGENTXDR_JUDGE_NUM_CTX` lower.

### Fixed

- **The judge sees more of a long step, and what it did not see is recorded.** Long texts are judged in up to four parts,
  broken characters are replaced first, and an unclear answer is asked once more. A step that was not judged as a whole
  gets a signed `judge` record and counts in `/health`, `GET /v1/stats` and the console. The alert `judge_incomplete`
  reports such steps in groups.
- `AGENTXDR_JUDGE_TIMEOUT_S` is for all judge calls of one step together.
- **A decimal number in a field that is stored as it is, such as `gen_ai.usage.input_tokens: 5.0`, is kept as text.**
  The step was answered with 500 and not recorded.
- `/health` shows how many events of other senders the router feed did not read. An event that names a step kind in
  another spelling and has a value the node refuses is reported as unreadable, no longer as another sender's.

Details: `docs/OPERATIONS.md`, "Detection".

## 0.5.0 — 2026-12-22 — business units, alert export, cases and replay; one rule for the mode

### Before you upgrade: name the mode in only one place (breaking)

The node does not start when two places name different modes, or when one place empties the mode while
another sets it. This counts for `AGENTXDR_MODE` and the old `AGENTDR_MODE` alike: the current name no
longer wins over the old one for the mode. Until now a mode in your `compose.override.yaml` won over
`.env`, and one in front of the compose command was ignored. Check this **before** you run the update,
in the folder of `compose.yaml`:

```bash
docker compose config | grep "_MODE:"; grep -E "^ *(export +)?AGENT.*_MODE *=" .env 2>/dev/null; env | grep "^AGENT.*_MODE="
```

- **Nothing, or the same mode in every line** (`AGENTXDR_MODE: enforce`, `AGENTXDR_MODE=enforce`):
  nothing to do. One case to know: a mode that stands only in your shell (the last command prints it,
  the others do not) was ignored until now, and counts from this version on.
- **Two different modes, or an empty one (`AGENTXDR_MODE: ""`) beside a mode:** keep the mode you want in
  one place and delete the line from the others: `.env`, `compose.override.yaml` or an `env_file` it
  names, and your shell. Run the check again, then update.
- **Which mode did 0.4.9 run with?** The one in the line `AGENTXDR_MODE:` of the check (with the colon).
  Without that line, or when it is `""`, the one in `AGENTDR_MODE:`; without both, `shadow`. This holds
  after the update too. The lines `AGENTXDR_COMPOSE_MODE:` and `AGENTXDR_COMPOSE_OLD_MODE:` are new, may be
  empty, and say nothing about it.

`install.sh` makes the same check: it stops with the line below, changes nothing, and the version you
have keeps running. If you updated another way first, `docker compose logs` shows `error: two different
modes: …` with the places. Put it right the same way and run `docker compose up -d`. The stored data is
untouched, because the node stops before it opens its files; steps sent to it meanwhile are not recorded.

### Before you upgrade: keep a way back

0.4.9 does not start with a tokens file that holds a token with the role `analyst` or with a `tenant`; both
are new. Keep a copy of today's tokens before you update:

```bash
docker compose exec agentxdr cp /data/tokens.yaml /data/tokens-0.4.yaml
```

With `AGENTXDR_TOKENS_FILE` set, use that path instead of `/data/tokens.yaml`. To go back, put the copy in
place while the new version still runs, then run the `install.sh` of the release v0.4.9 again.
Tokens made since the copy are gone then, and tokens you removed since are valid again: remove those from
the file again before you start 0.4.9. The ledger stays as it is.

```bash
docker compose exec agentxdr cp /data/tokens-0.4.yaml /data/tokens.yaml
```

### Before you upgrade: in enforce mode, label your tool calls

This matters if your node runs in `enforce` and a sender other than the broker reports steps to it or asks
`POST /v1/check`. In enforce mode an inline step in the documented format is held when it is a tool call without a valid consequence; a step with a missing or unknown kind that names a tool counts as one.

- **What to do, best before the update:** let the sender put `"kind": "tool_call"` and a `consequence`
  (`read_only`, `reversible`, `irreversible` or `financial`) in the payload of every tool call; on OTel spans the
  attributes `gen_ai.operation.name: execute_tool` and `bulletproof.consequence`. 0.4.9 reads both too.
- **How to check first:** run the new version with `AGENTXDR_MODE=shadow` for a while. Nothing is held then, and
  `would_hold` in `GET /v1/stats` counts the steps that enforce mode would hold. `GET /v1/holds` shows the newest 100
  of them with the reason (`?limit=1000` for more). When only steps are left that should wait, set `enforce` again.
  While the node is in shadow it holds nothing and freezes no agent.
- **If you forward single spans from an OTLP/JSON export to `POST /v1/ingest/otel`:** send the attributes as an
  object, `{"gen_ai.operation.name": "execute_tool"}`, not as OTLP's list of `key` and `value`. The list, and a whole
  export (`resourceSpans`), are refused with 422 and a message that says so.
- **If a router payload carries a label twice,** as `consequence` and `bulletproof.consequence`, the stricter one
  counts. The same goes for `origin`, `sink_trust` and `data_sensitivity`.
- **You may see a new alert, `unknown_field_value`** (medium, also in shadow mode and whatever your alert threshold is).
  It means that a sender uses a value the node does not know, for example in `sink_trust`; correct it at the sender. Each
  such step is noted in the signed ledger (`unread_field`; on a `check` record `unread_fields`).

Nothing changes for the broker's hold check. Steps pulled from a feed are never held.

### Upgrading from 0.4.x: `POST /v1/release` changes (breaking)

A script or tool that calls `POST /v1/release` must change its request body together with
the node upgrade; the console comes with the node and needs nothing. A step-up is now
required, and the top-level `reason` moves to `step_up.reason`:

```jsonc
// 0.4.x
{"agent_class": "research", "reason": "cleared after review"}
// from 0.5.0
{"agent_class": "research",
 "step_up": {"token": "<the caller's own bearer token, again>", "reason": "cleared after review"}}
```

- `step_up.token` must be the same token as the request's `Authorization` bearer.
  `step_up.reason` is 8 to 500 characters once stripped; 0.4.x also accepted a shorter one or none.
- **No body works on both versions.** Prepare the callers beforehand, upgrade the node,
  then switch them. Do not send `step_up` to a 0.4.x node: it answers 422, releases
  nothing, and repeats the rejected input, the token included, in that answer. A caller
  that must work across the upgrade can read `version` from `GET /health`: 0.4.5 (the
  first release with this route) to 0.4.9 take the old body, 0.5.0 and later the new. A build from main since step-up landed (#9) takes the new
  body whatever version it reports.
- After the upgrade an old body is refused and nothing is released: 403 `step-up required`
  without `step_up`, 422 when `reason` is sent beside it. The class stays frozen until a
  new body, or the console, releases it. No setting restores the old body.
- The role (`operator`) and the success answer are unchanged.

Details: `docs/OPERATIONS.md`, "Step-up on destructive requests".

### Upgrading your own image with Memgraph

Only if you run your own image with the Memgraph driver: move `AGENTXDR_MEMGRAPH_URI` from `.env` to
`environment:` in `compose.override.yaml` before you update. The new `compose.yaml` ignores the one in
`.env`, and the node would use its in-memory graph.

### Upgrading with a broker after 0.4.0: the contain token

Only for a node that freezes agents (`AGENTXDR_BROKER_CONTAIN_TOKEN` is set). With an
`operator` token such a broker still freezes, but every release answers 502 `unfreeze failed:
broker refused (403 step-up required)` and the class stays frozen. The `responder` role needs a
broker after 0.3.1; with an older one, upgrade the broker first. Then:

1. At the broker, run `aab token create agentxdr-contain --roles responder`. It prints the new token once.
2. Restart the broker, or run `aab token reload` there. Until then it does not know the token.
3. Put it in `AGENTXDR_BROKER_CONTAIN_TOKEN` in the node's `.env` and run `docker compose up -d`.
4. `GET /health` shows the check `containment` as `ok`. A token that cannot release shows only
   at the first release: the check then turns `degraded` and names the role.

### Not included: memory rollback

Memory rollback is not included in this release. Memory written from tool content is
recorded as a detection (`medium`), and an alert follows when that content is read again (`high`), as before;
`GET /v1/memory/rollbacks` and `POST /v1/memory/rollbacks/{id}/undo`
answer 501. No release had it. If you built from main and set `AGENTXDR_MEMORY_ROLLBACK`,
remove it or set it to `off`: with any other value the node does not start, and says so. Memories
such a build hid stay hidden, and this version cannot bring them back: undo them before you upgrade.

### Changed (settings)

- **The pre-0.4.0 `AGENTDR_*` names stay until 0.6.0**, not 0.5.0 as announced: the variables, the
  `agentdr` command and import, the `.agentdr` data dir and `/.well-known/agentdr-node.json`.
- **A setting the node refuses at the start is one `error:` line** and exit 2, not a traceback. It names
  the setting, what is allowed and where to change it. In a container it repeats in the log
  (`docker compose logs`) until the setting is right, because the container keeps restarting.

### Fixed (mode in front of the compose command)

- **`AGENTXDR_MODE=shadow docker compose up -d` was ignored** when `.env` said `enforce`, and the
  other way round, without a word. It now counts, and two different modes stop the start (see
  "Before you upgrade"). It needs the new `compose.yaml` (`install.sh` writes it).
- `agentxdr serve`, which the container runs, logs one line at every start: the mode and the places it
  came from.
- `install.sh` also reads the mode in `.env` itself and stops when the node would run in the
  other one. Compose does not tell the node about that line when your override and the front
  of the command both name a mode.

### Fixed (feeds and alert export)

- **A step in a feed that cannot be read no longer stops the feed.** It is skipped and logged. Rows counted
  as `unreadable` are reported in groups: a signed `feed_skip` record and an alert `unreadable_feed_row` when
  it starts (`medium`), then at most one summary an hour; 20 or more within 10 minutes are `high`. `/health`
  and `GET /v1/stats` count them. Events the node does not take for agent steps are counted as `foreign`. See
  "Feeds" in `docs/OPERATIONS.md`.
- A feed that answers again is no longer shown as failed until its next new row.
- **An alert the OTLP collector rejects counts as failed**, not as sent, and `/health` shows it. A
  collector can answer 200 and say in the body that it took nothing.

### Added (memory ids on a step)

- A step may name the memory ids it wrote (`bulletproof.memory_ids` in an OTel span, `memory_ids`
  from the event-router). They are kept on its record; a malformed list is refused at ingest.

### Fixed (review findings left open on #30 and #32; error answers)

- **Tenant folders are made 0700 by handle, and only when they are the node's own.**
  `tenants/` and each tenant folder are opened without following a symbolic link, must
  belong to the account the node runs as, and the mode is set on the folder opened. A
  folder of another account, or one the node's account cannot read
  (`chmod 700` it), stops the start and is left as it was. On macOS, so does one with an
  access list that allows anything (`chmod -N` it). Where the platform cannot tell
  who owns a folder (native Windows), a node with business units refuses to start.
- **A node does not start when a ledger does not take a write.** With a read-only ledger or
  folder, ingest answered 500 while `/health` said `ok`. The start now writes one record to
  each ledger and rolls it back, on single-tenant nodes too, and a failure is one `error:` line.
  A ledger another process holds open for reading at that moment is refused too.
- **`/health` is `down` after a failed ledger write**, until a write succeeds, and while a
  business unit admitted after the start cannot be opened.
- **A business unit's ledger says whose it is.** One node key signs every ledger, so another
  tenant's, put in the wrong folder, verified and was served. A unit's ledger now begins with a
  signed `ledger_owner` record; the node and `verify-ledger --tenant` refuse one of another tenant
  by name. A default ledger from 0.4.x is unchanged, and 0.4.9 verifies the new ones. Only for who
  ran a build from main with business units: a unit ledger without that record is refused; move it
  out of the folder, and the node starts a new one.
- **A node with business units does not start on a ledger whose chain is broken**, the default
  tenant's included: records put in from another ledger would be served under its owner's name.
  If only the signature of an earlier record is damaged it does start: the later records still prove
  the content, and `verify-ledger` names the record. A node without business units starts on a
  damaged record of any kind, goes on recording, and `verify-ledger` and `GET /v1/ledger/verify` show
  the break. A record it cannot read back is left out of the triage, case, verdict and response state.
  **Known limit:** a list or feed that contains a damaged record can answer 500, and the web console,
  which loads them all, may then not open. See "A ledger or folder the node refuses" in `docs/OPERATIONS.md`.
- **Nodes that start at the same moment on a new data dir keep one node key and one privacy key.**
  Each made its own, and a ledger could be signed with the key that was lost. Key files are now
  written whole, never half. Native Windows has no such lock: run one process at the first start there.
- **A node key that cannot be read or made is one `error:` line** and exit 2, not a traceback, in
  `serve` and `init node`.
- **`python -m agentxdr` exits with the command's code.** It always exited 0, also when
  `verify-ledger` found a broken chain; the `agentxdr` command was right.
- **`verify-ledger` opens the ledger read-only.** It added missing indexes to the ledger it was
  checking, and failed on one it could not write. It exits 2, not checked, on a file that is not a
  ledger, a ledger in WAL mode, or without a usable node key. `--file` checks a copy. The remedy for files
  of another account is now to copy them (`docs/OPERATIONS.md`, "A ledger or folder the node refuses").
- **An OTel span whose `context` is not an object answers 422.** It answered 500.

### Changed (default ledger)

- The export of a new default ledger starts with a signed `ledger_owner` record, and a 0.4.x node
  shows it as one feed entry after a downgrade.

### Added (Phase 3 done: the zero-sibling CI job, C3.5)

- **CI job `zero-siblings`** runs the whole suite with AgentXDR alone, through
  `scripts/zero-siblings.sh`: in a new network namespace that has only loopback, as the
  calling user and with the caller's environment, with `AGENTXDR_ZERO_SIBLINGS=1`. With
  that switch, `tests/conftest.py` stops the run before any test when a partial run is
  asked for (paths, `-k`, `-m`, `--deselect`, `--ignore`, `--ignore-glob`, `--lf`,
  `--ff`, `--sw`, `--sw-skip`, `--sw-reset`, `--collect-only`, `--setup-only`,
  `--setup-plan`, `-o`, `-c`, `--rootdir`, `--confcutdir`, a run from a subfolder, a
  config file other than `pyproject.toml`, or pytest's discovery settings narrowed), or
  when a sibling could be reached: any setting the node reads for a broker,
  event-router, memory bridge, Memgraph, judge, webhook, SIEM or feed is present, even
  empty (under `AGENTXDR_` or `AGENTDR_`), or a sibling test gate is; the broker's `aab`
  package or the Memgraph driver is importable; an interface besides loopback is up or
  the kernel has a route off the host; or a sibling's default port answers on IPv4 or
  IPv6 loopback. At the end it fails the run unless each module that needs a sibling
  (`tests/test_contain_e2e.py`, `tests/test_memory_rollback_e2e.py`,
  `tests/test_memgraph.py`) was skipped at collection or setup with its own
  missing-dependency message (`authz-broker not installed`, `no memory stack`, `set
  AGENTXDR_TEST_MEMGRAPH_URI`; not pytest's empty-parameter-set skip), and ran no test
  (one that reaches its body, fails in setup, or is an xfail, counts as run); every test
  module under the test paths was collected; every collected test reached its call or
  stopped at setup, none deselected; and another test, not one of the check's own,
  passed. The script exits 70 if pytest passes without the check's summary line. The
  job's last two steps are negative controls: a run with `AGENTXDR_BROKER_URL` set, and
  one outside the namespace, must each stop with the check's message.
  `tests/test_zero_siblings.py` checks the rules on small suites, that every setting the
  node reads is sorted as a sibling's or the node's own, and that the list of sibling
  modules matches the tests that read a sibling gate or import a sibling's package.

### Added (CI)

- **CodeQL** (actions, JavaScript/TypeScript, Python) on pushes to main, pull requests
  to main and weekly. On a private repository the analysis is skipped unless the
  repository variable `CODEQL_ON_PRIVATE` is `true` (it needs Advanced Security there).

### Changed (docs, C3.5)

- `docs/OPERATIONS.md`: the Rollout section says what shadow mode records (`would_hold`
  holds, `not_acted` responses with `why: shadow`) and how to read it before switching,
  and no longer suggests a per-consequence enforce switch, which does not exist (the
  mode is node-wide). A new Siblings section lists each optional sibling, its settings
  and what it adds, in place of a list of services AgentXDR does not use (Postgres,
  Qdrant, n8n). The Tenants section has a table of each tenant's files.
- README: business units, shadow mode, the Phase 3 status and the CI jobs.

### Added (Phase 3: multi-tenant business units, C3.3)

- **Tenants.** A `tokens.yaml` entry may name a `tenant` (`agentxdr token create
  --tenant finance`); a token without one belongs to the `default` tenant, so a node
  whose tokens name no tenant is unchanged. Each tenant has its own ledger, privacy key,
  correlation graph, detection state, alerts, triage, holds and cases, under
  `<data dir>/tenants/<id>/` (the default tenant keeps the data dir's own files). Every
  `/v1` route reads and writes only the caller's tenant, taken from its token and never
  from the request; another tenant's id answers as an unknown id does, and nothing is
  recorded. On a shared Memgraph each tenant has its own label prefix. A business
  unit's alerts, `/v1/whoami`, console sign-in and `/v1/stats` name its tenant, and the
  console shows it. Feeds, containment and broker verdicts stay
  with the default tenant. `agentxdr verify-ledger --tenant` checks a tenant's ledger.
  Each tenant has its own SIEM exporter (queues and counters). With tenants, `GET
  /health` shows no counts, takes each dependency's worst tenant, and adds a
  `tenant_ledgers` line. Tenant state that is a symbolic link, lies off the state root
  or has another hard link or another tenant's identity (a bind mount) is refused; so is one token hash under two
  tenants' entries. Tenant folders are made 0700. The alert webhook stays the default
  tenant's: a business unit's alerts go to the SIEM export and its API, not the
  webhook. On sign-out, or a new sign-in, the console clears everything the last token
  was shown and drops any answer to a request made before it (an export, a release, a
  triage).
- **`tests/test_tenancy.py`** checks every route the app serves is public or a `/v1`
  route that takes the tenant scope and answers 401 without a token, then sweeps every
  route as each of three tenants: no answer shows another tenant's markers, record ids
  or hashes; another tenant's id answers 403, 404 or 409 exactly as an unknown one and
  records nothing; no call writes to another tenant's ledger; no answer changes while
  other tenants work. A route with path parameters, a body, or query parameters beyond
  `limit` and `include_console` must have a probe, or the test fails. Negative
  controls: one shared plane, a route reading the default plane, a route with no probe,
  an id in a query, a size-only leak, a mount, a refusal that records, and a route that
  answers a foreign id differently each fail. `tests/browser/test_console_tenants.py`
  signs one tenant out and another in on the same page and holds a case export past
  sign-out.

### Added (Phase 3: forensic replay, C3.4)

- **`agentxdr replay`** (and `agentxdr.replay.replay_rows`) verifies a whole ledger
  (`ledger.db` or a `/v1/ledger/export` file) against the node's public key. It then
  re-runs every recorded step, in order, through a fresh engine and compares each
  step's signals with its signed `detections` record.
- **Outcomes:** a ledger with one altered record fails verification and is not
  replayed. Findings that needed plaintext (credential patterns, the judge) are
  reported as `recorded_only`, and their flagging effect is replayed. Each step is
  replayed under the catalog version it was recorded under, so a ledger that spans an
  upgrade replays when its records show where the upgrade happened. Catalog v1 ships
  as `detect/catalog.v1.yaml`, and `--catalog` (repeatable) adds or replaces a version.
  A step whose version the ledger cannot tell (it raised nothing, and the records on
  either side name different versions, or it comes after the last record of a ledger
  recorded under an older catalog than the newest available) is also replayed under
  each version it could have run under, by one shadow engine per version that sees the
  whole ledger (time stays linear in the ledger). If those disagree, it is
  `catalog_ambiguous`, not a pass. A recorded version that goes down is reported as a
  note. Severity is compared as well as the signal. A `detections` record for no step, or a second one for a step, is a
  problem, as is a step outside `--trace` that does not reproduce.
- **`--expect-head SEQ:HASH`** fails a ledger cut short before a pinned record, which
  a chain checked from seq 1 cannot show. Two endpoints give a head:
  - `GET /v1/ledger/export` returns the head it ends at (`X-AgentXDR-Ledger-Head`);
  - `GET /v1/ledger/verify` returns the head of an intact chain.
- **Exit codes:** exit 0 needs a ledger that ends exactly at its pin. A run that is
  unpinned, or has records after its pin, exits 3 even when everything reproduced,
  unless `--unpinned` is passed. An empty ledger never passes, and bad input
  (including a malformed key or pin) exits 2.

### Added (Phase 3: A2A and delegation-graph detections, C3.1)

- **Six delegation detections** (catalog version 2): `delegation_scope_escalation`
  (a delegate acts outside, or holds more than, its delegator's granted scope),
  `delegation_principal_switch` (a delegate acts for another person than its delegator),
  `unverified_delegator` (tier 1: the delegator is an identity the broker did not verify),
  `delegation_cycle`, `delegation_depth` (`max_depth`, default 4) and `delegation_fan_out`
  (`fan_out_threshold` distinct delegates in `window_seconds`). Each has a firing test
  and a control (`tests/test_delegation.py`).
- **Per session, bounded, and apart from the graph store** (`detect/delegation.py`).
  The five tier-2 rules compare steps of one session only, so reusable agents across
  tasks raise no cycle, depth or fan-out, and they read nothing from the graph store,
  so a restart or a second node neither re-fires nor silences them.
  - Depth is the longest chain through an edge.
  - A loop of any length is a cycle.
  - A delegate is compared with the nearest delegator above it that holds a grant or
    principal.
  - State is capped per session and per node, and one step adds fewer than 30 units of
    it. Counters record what was not kept.
  - Grants over 16 tools are kept as a fixed-size keyed filter, which never flags a
    tool the delegator held. Long strings are kept as digests.
- **Playbook `alert-delegation-abuse`** (since playbooks version 2; this release ships version 4) answers all six with an
  alert only: a delegation edge is the delegate's own claim, never grounds to contain.

### Added (Phase 3: SIEM federation, C3.2)

- **Alert export to OpenTelemetry and syslog**, both off by default:
  - `AGENTXDR_SIEM_OTLP_URL` (+ `AGENTXDR_SIEM_OTLP_HEADERS`) POSTs each alert as an
    OTLP/HTTP JSON log record;
  - `AGENTXDR_SIEM_SYSLOG_URL` (`udp://`, `tcp://`, `tls://`; + `_FACILITY`, `_CA_FILE`)
    sends each alert as an RFC 5424 message, octet-counted on TCP and TLS.
- **Exported alerts are the signed `alert` records**, with their ledger `seq` and
  `hash` and the record time. Export is best effort. Each sink has its own bounded queue
  and thread, so it never blocks ingest and a slow sink never holds up the other.
  Counters are in `/v1/stats` (`siem_*`), and `/health` has `siem_otlp` and
  `siem_syslog` checks. A bad setting (URL, port, header value or CA bundle) stops the
  node at start.
- **Caller values cannot forge syslog messages.** Control characters in `agent_id` or
  `trace_id` are escaped in structured data. Only a valid W3C trace id becomes the
  OTLP `traceId`. On UDP, an alert too large for one datagram is cut to fit.
- **No product-specific wiring.** Any collector or SIEM that reads OTLP or syslog
  takes the alerts from there. Tests use a local collector stand-in and UDP, TCP and
  TLS syslog sinks, and show that nothing is sent with export off.

### Security (admin consoles plan, Phase 0)

- **The console token is in page memory only.** It was kept in `sessionStorage`; it now lives
  in one variable of the shared console kit, so reloading the page signs you out and no script
  can read it back from storage.
- **Idle sign-out.** The console signs out after `AGENTXDR_CONSOLE_IDLE_MINUTES` (default 15,
  `0` turns it off) without a person's input; background refresh does not keep it alive, and
  input after the limit (a laptop waking from sleep) ends the session instead of extending it.
  Idle sign-out drops the token from the page; it does not revoke the token.
- **Console activity is on the ledger.** `POST /v1/console/signin` (auditor or operator) and
  `POST /v1/console/signout` (cause `user`, `idle`, `unload` or `error`) write signed `console`
  records; an `ingest` token cannot sign in. Repeats from one token within 60 seconds are
  answered but recorded once, so a read-only token cannot flood the ledger. `GET /v1/whoami`
  (any role) answers who a token is. `/v1/feed` leaves `console` records out unless
  `include_console=true`, so they never push agent activity out of the feed window.
- **Ledger export.** `GET /v1/ledger/export` (auditor or operator) streams the ledger as JSON
  lines, each row as stored with its hash and signature, and records the export first, so the
  export lists its own record. It reads the ledger in pages, so ingest is not held up, and one
  token may export once every 10 seconds (429 otherwise).
- **Cross-site writes refused.** A state-changing request a browser marks as cross-site or
  same-site (`Sec-Fetch-Site`), or whose `Origin` does not match `Host` when that header is
  absent, answers 403 before authentication. Origins are compared case-insensitively with the
  scheme's default port dropped. Clients without those headers (collectors, the
  broker, the CLI) pass. `AGENTXDR_CONSOLE_ORIGINS` lists exact extra origins for a console
  behind a proxy that rewrites `Host`. The rule is the same as the authz broker's.
- **Shared console kit.** `src/agentxdr/console/kit.js` is a byte-for-byte copy of the authz
  broker's `src/aab/console/kit.js` (token, idle sign-out, request sending, escaping), pinned
  by hash in `tests/test_console_kit.py`.

### Added (admin consoles plan, Phase 1: C2.8)

- **`analyst` role.** Reads everything an `auditor` reads, may sign in to the console, and
  triages alerts. It cannot release a contained class. `agentxdr token create --role analyst`.
- **Alert triage.** `POST /v1/alerts/{alert_id}/triage` (analyst or operator) sets an alert's
  status (`new`, `acknowledged`, `false_positive`, `escalated`) with an optional note of up to
  1000 characters, and writes a signed `triage` record (alert id, status, note, actor, roles,
  previous status). An unknown alert is 404; extra fields are 422. `POST /v1/alerts/triage`
  sets one status on 1 to 200 alerts, one record per alert, and records nothing if any id is
  unknown. Repeating an alert's current status and note is answered and not recorded again.
- **`GET /v1/alerts`** returns each alert's own record id as `alert_id` and its latest triage
  (`triage.status`, `new` by default), and filters with `?status=`.
- **`GET /v1/responses`** also returns `contained`, `owed` and `containment_link`;
  **`GET /v1/holds`** returns each hold's own record id as `hold_id`.
- **Console.** Role-aware (auditor read-only; analyst triage; operator triage and release).
  New tabs: Holds (with the linked broker verdict), Responses (contained classes, Release with
  step-up, the response log), Playbooks (read-only) and Health (the `/health` checks). The
  Alerts tab shows triage status, filters by it, and has per-alert triage and bulk acknowledge.
  Still textContent only, under the same CSP; the token is still in page memory only.

### Added (admin consoles plan, Phase 2: C2.6 case management)

- **Cases.** `POST /v1/cases` (analyst or operator) opens a case from alerts and/or
  sessions; `POST /v1/cases/{id}/notes`, `/links` and `/status` add notes, link more
  alerts or sessions, and close or reopen it; `GET /v1/cases` and `GET /v1/cases/{id}`
  (any reader) list cases and show one with its notes and timeline. Every change is a
  signed `case` record; cases are rebuilt from the ledger at start. Alerts put on a
  case are triaged `escalated` with the case named in the note.
- **Case timeline** built from the ledger on request: the steps, hold checks,
  detections, alerts, holds, responses and verdicts of the case's sessions, the triage
  of its alerts, and the case's own records, in ledger order.
- **Case export that verifies.** `GET /v1/cases/{id}/export` (any reader; one per token
  every 10 seconds; recorded) returns the case's records as stored plus a signed
  `export` record holding their count and the digest of their `[seq, hash]` list.
  `agentxdr verify-case <file> --public-key <hex> [--ledger <ledger.db or ledger export>]`
  (and `agentxdr.cases.verify_case_export`) checks every hash and signature, the
  digest (a record altered, added or left out fails), that the case summary in the file
  matches the case's own records, and that each record is the one the intact chain
  holds at its seq. With no ledger it exits 2 unless `--no-ledger` is given.
- **Console Cases view**, also at `/console/cases`: case list with open/closed filter,
  case detail (alerts, sessions, notes, timeline with seq and hash), New case, Open case
  from selected alerts or from a session, notes, close and reopen (analyst, operator),
  and Export for every reader. Still textContent only, under the same CSP.
- **Limits.** Case changes: 120 per token per minute (`Config.case_writes_per_minute`),
  else 429 with nothing recorded; alerts a case change names also count against the
  triage budget. Titles up to 200 characters, notes up to 4000, 200 alerts and 50
  sessions per request.
- **Consistent reads, bounded work.** One case answer, and one export with its export
  record, are each read in one ledger snapshot (`Ledger.snapshot()`), so no record lands
  in between. Case reads use new ledger indexes (trace id, the step a detection is about,
  a triage's alert, a case record's case), built at start.
- **`verify-ledger` also checks stored columns** (seq, record id, time, kind, previous
  hash) against the signed body; a row whose stored kind was changed now fails. Each
  stored body must also be exactly the signed bytes: a body with a repeated key (read
  differently by SQLite and by Python), extra space or an added field now fails, in
  `verify-ledger`, `verify-case` and the case export check.
- **422 answers name no unknown field.** An extra field's error is reported at `body`,
  so its name (caller input) is not repeated; this also applies to the triage routes.
- **Browser check.** `tests/browser/test_console_cases.py` drives `/console/cases` with
  Playwright at 1440 and 400 px against a node run as a plain process, verifies the
  downloaded export against the node's ledger, and checks an altered export fails. It
  is skipped without Playwright; the CI job `console-browser` installs it and requires it.

### Security (admin consoles plan, Phase 1)

- **Step-up on release.** `POST /v1/release` needs
  `"step_up": {"token": "<the caller's own token re-entered>", "reason": "<8 to 500 characters>"}`,
  checked on that request: the re-entered token must be the same token entry as the bearer
  (compared by stored hash, in constant time; another valid token is refused). Missing: 403
  `step-up required`; wrong token or bad reason: 403 `step-up refused`. The reason and actor go
  on the signed `response` record (with `step_up: true`); the re-entered token is never stored,
  logged or echoed. The same contract as the authz broker's.
- **422 answers never echo the request.** An app-wide handler answers every request-validation
  error with each error's `loc`, `type` and `msg` only, dropping FastAPI's `input` and `ctx`, so a
  body that is not a JSON object (for example `["<token>"]` sent to `/v1/release` or a triage
  route) is no longer repeated back. Same as the authz broker's handler.
- **Triage is rate-limited per token.** Each token may triage at most 400 alerts per minute
  (sliding 60-second window; each distinct alert a bulk request names counts, recorded or not).
  A request that would go over answers 429 with `Retry-After: 60`, records nothing and is not
  counted. 400 is two full 200-alert bulk actions, so normal console use fits. Set by
  `Config.triage_per_minute` (`0` = off); no environment variable.
- **A broker 403 on freeze or unfreeze is named.** The `POST /v1/release` 502, the failed
  freeze's `response` record (new `refused` field) and the `containment` health detail say the
  broker refused; when the broker's detail starts with `step-up required`, they say the contain
  token must be a responder-only token and to re-mint it at the broker with role `responder`.
  The broker's own text is not copied.

### Changed

- The ledger gains one `console` record per console sign-in, sign-out and export; a tool that
  counts records should expect them.
- **Breaking for `POST /v1/release` callers:** the top-level `reason` field is replaced by
  `step_up.reason`, and a step-up is required (see Security). A body that still sends `reason`
  answers 403 `step-up required` without `step_up`, and 422 with it.
- The ledger gains `triage` records; `GET /v1/stats` counts `triaged_<status>`.
- **Contain token: responder-only is required with brokers after 0.4.0.** Those brokers require
  step-up on `/v1/unfreeze` from any token holding `operator`, which AgentXDR cannot send. An
  `operator` contain token there still freezes, but release fails (502, the class stays frozen).
  Re-mint `AGENTXDR_BROKER_CONTAIN_TOKEN` at the broker with role `responder` only. An `operator`
  contain token works for both freeze and release only with brokers 0.4.0 and older.

## 0.4.9 — 2026-12-20 — first-run tokens to a file; stricter data-volume checks

A hotfix cut from 0.4.8.

### Added

- **`install.sh --tokens-out FILE`.** When the installer creates tokens (on the first
  start, or for an existing node whose tokens file is missing), the `agentxdr init node`
  output that carries them goes to `FILE` instead of the terminal, and the installer
  prints only where it is. `FILE` is created with mode 0600; an existing file or a
  symlink there is refused before any token is created. Without the flag the tokens are
  printed once, as before. Any other argument is now refused. As in the authz-broker's
  installer, this keeps tokens out of an install log. (bulletproofsoftware#176)

### Fixed

- **`install.sh` refuses a path setting that ends in a line break.** The probe checks
  `AGENTXDR_DATA_DIR` and `AGENTXDR_TOKENS_FILE` as the container holds them; before,
  command substitution stripped a trailing line break, so the check passed a path the app
  would not use. (#25)
- **`install.sh` counts a file named only with line breaks as a file.** The empty-volume
  check now prints a fixed marker for each entry it finds under `/data`, so such a name no
  longer makes the volume look empty; a volume that cannot be listed still stops the
  install. (#25)
- **`install.sh` says how to move a node at the app's relative default onto `/data`.** An
  empty `AGENTXDR_DATA_DIR` is still refused; the message now gives the command that copies
  the running node's files onto the volume. (#25)
- **The feed cursor file is written through a fresh temp file.** It used a fixed
  `feeds.tmp` beside it, so a link planted there could send cursor writes off the volume.
  The temp file is removed if the write fails, and the cursor file is now created 0600.
  (#25)
- **State temp files stay in the folder that was checked.** The token store and the feed
  cursor create their temp files in the real folder of the state file, so a `..` after a
  link no longer moves them elsewhere. (#25)
- **A mount name that is not UTF-8 no longer stops the state-root check.** Mount points
  are read from `/proc/self/mountinfo` as bytes and decoded as the OS decodes paths. (#25)
- **Starting `agentxdr.server:build_app` as a Uvicorn factory runs the state-root check.**
  It runs before any state is opened, as `agentxdr serve` does. (#25)

## 0.4.8 — 2026-12-20 — the node refuses to start with its state off the data volume

A hotfix cut from 0.4.7.

### Fixed

- **The node refuses to start with its state off the data volume, however it is
  started.** The image sets `AGENTXDR_STATE_ROOT=/data`; `init`, `token`, `serve` and
  `verify-ledger` then check that the data folder, node key, privacy key, ledger and
  tokens file all resolve under `/data`, on that mount, following symlinks (through
  folders that do not exist yet) and relative paths, and stop with exit code 2
  otherwise. This covers a plain `docker compose up -d` or `run`, which never goes
  through `install.sh`'s check. (#25, #26)

## 0.4.7 — 2026-12-20 — the installer keeps the node's files on the data volume

A hotfix cut from 0.4.6.

### Fixed

- **`install.sh` refuses a data folder or tokens file that is not on the `agentxdr-data`
  volume.** Since 0.4.6 loads the `.env` file beside the compose file as an `env_file`, an
  `AGENTXDR_DATA_DIR` or `AGENTXDR_TOKENS_FILE` set there reaches the app. Pointed outside
  `/data` (or set empty, which means the app's relative default), it put the node key,
  tokens and ledger in the container's own storage, lost when the container is replaced,
  while the installer still looked for `/data/node.key`. The installer now asks the image
  it has just pinned and checked where the app will put them, resolving the settings as
  the app does (current name, then the old `AGENTDR_` name), and stops with a message when
  either is off the volume. A folder under `/data`, such as `/data/node`, is kept as it is:
  nothing is pinned, so an upgrade never moves a node's files. (#23)
- **`install.sh` looks for the node key in the node's own data folder, and never starts a
  new node on a data volume that already holds files.** If there is no key at
  `<data folder>/node.key` but the volume is not empty (or cannot be listed), it stops
  instead of creating a new identity and ledger beside the old ones. If the key is there
  but the tokens file is not, it keeps the key and creates new tokens (shown once). Paths
  are resolved inside the container, so a symlink out of the volume is refused and a
  relative path that lands under `/data` is accepted; a setting that spans several lines
  is refused.

## 0.4.6 — 2026-12-20 — enforce mode set in the standalone install reaches the container

A hotfix cut from 0.4.5. It carries only this fix; the features merged on main since
0.4.5 ship in a later release.

### Fixed

- **`AGENTXDR_MODE=enforce` set in the standalone install's `.env` had no effect.** The
  compose file (`compose.yaml` and the copy `install.sh` writes) never passed it into the
  container, so AgentXDR stayed in shadow and containment kept recording `not_acted`.
  `JUDGE_TIMEOUT_S` and `FEED_INTERVAL_S` were dropped the same way. The compose file now
  loads `.env` as an `env_file` (`required: false`; needs Compose 2.24 or later), so every
  setting there reaches the container as written, pre-0.4.0 `AGENTDR_*` names included.
  Its `environment:` entries are those of 0.4.5, unchanged, so a service `env_file` that
  set the mode or the timings in 0.4.5 still does. (#20, #21, #22)
- **A mode other than `shadow` or `enforce` is refused at startup** instead of silently
  meaning shadow; `" Enforce "` now counts as `enforce`. An empty setting counts as unset.

## 0.4.5 — 2026-12-14 — response playbooks, containment through the broker, verdicts on held steps

A patch version, as chosen for this release (0.5.0 stays the release that removes the
`agentdr` aliases). Shadow, the default, still acts on nothing, and with no
`AGENTXDR_BROKER_CONTAIN_TOKEN` playbooks are alert-only. The one removal is
`Responder.step_up()`, a Python method that could never succeed. Containment works with
broker 0.3.1 (`operator` token) and broker 0.4.0 (`responder` token).

### Added (Phase 2: human step-up, C2.5)

- **Verdicts on held steps.** A person's approve or reject of a broker escalation is
  read from the broker's feed (its signed `aab.escalation.approve` / `reject` control
  records) and signed into this ledger as a `verdict` record. The record names the
  person, the escalation and the decision, and links to the `check` and `hold` records
  this node wrote when it held that decision (the earliest check for that decision id;
  later checks naming it are counted as `check_candidates`). The broker's signer and
  signature are kept on it, not verified (no broker key is configured).
  `GET /v1/verdicts` (auditor or operator) lists them. AgentXDR approves nothing, and the broker needs no new route or token:
  the hold is the broker's escalation, as the DEC-07 hold check already makes it. Each
  broker record is recorded once, also when the feed re-reads a page after a crash.
- End-to-end tests against the real broker: a held exfiltration is escalated, approved
  at the broker, re-submitted with the approval and allowed, with the verdict linked to
  its check and hold. A rejected one stays refused. The negative control is a hold
  nobody decided plus a freeze, which yield no verdict.

### Changed

- `check` records name the token that made them (`caller`). The ledger indexes records
  by kind and check/hold references, so linking a verdict does not scan the ledger.
- The containment token (`AGENTXDR_BROKER_CONTAIN_TOKEN`) should carry the broker's new
  freeze-only `responder` role (broker releases after 0.3.1) instead of `operator`.
  Nothing in AgentXDR checks which role it holds. On broker 0.3.1 it must still be
  `operator`.
- A broker decision refused because the caller named an `agent_instance` that another
  key owns (brokers after 0.3.1) is filed under `unverified:<instance>`, never in that
  instance's session. Its class claim held, so it keeps its class (a bound key probing
  other agents' names can be contained) but adds no baseline fingerprint.
- `Responder.step_up()` is removed. Step-up is the broker's escalation, recorded from
  its feed.
- CI runs the broker end-to-end tests twice: against the released broker v0.3.1, and
  against broker main at the commit that adds the responder role and instance
  ownership.

### Added (Phase 2: graduated playbooks, C2.1; containment link, C2.2)

- **Response playbooks** (`src/agentxdr/respond/playbooks.yaml`, versioned content,
  validated against the detection catalog at load; every detection must be answered,
  and an action this version cannot run is refused rather than skipped). Each fired
  playbook writes a signed `response` record with each step's outcome; `GET
  /v1/responses` and `GET /v1/playbooks` (auditor or operator).
- **Containment through the broker.** The `contain` action freezes the acting agent's
  **class** at the broker (`POST /v1/freeze`) in enforce mode when
  `AGENTXDR_BROKER_URL` and the new `AGENTXDR_BROKER_CONTAIN_TOKEN` (operator role at
  the broker) are set; otherwise it records `not_acted` with the reason, so a node with
  no broker is alert-only. The class, because the broker binds keys to classes while
  an instance is a name the agent chooses: an instance freeze could be aimed at
  someone else's instance, or dodged by renaming. Version 1 contains on
  `exfiltration` only.
- Only deterministic (tier-1) evidence about a step the broker verified freezes
  anything: a step pulled from its decision feed whose caller it bound to the class. A
  step posted to `/v1/ingest/*` names its agent unchecked and is never contained
  (`identity_not_verified`); a tier-2/3 detection never contains
  (`evidence_not_deterministic`).
- A failed broker call backs off for 30 s; the freeze stays owed and is retried after
  (enforce mode only, bounded), survives restarts, and can be cancelled.
- `POST /v1/release` (operator): unfreeze, at the broker (`POST /v1/unfreeze`), a class
  this node froze, or cancel a freeze it owes; recorded with the caller's name.
- `agent_class` on the identity of steps read from the broker feed (set only when the
  broker bound the caller).
- Health check `containment` (off, ok, or degraded after a failed broker call).
- End-to-end test against the released broker (v0.3.1), the whole loop: the broker's
  hold check asks this node, which holds an exfiltration; this node reads the decision
  from the broker's feed and freezes the class; the agent's next `/v1/decide` is
  refused as `frozen`, release restores it, and with the link removed the same call is
  allowed. A second test shows an agent naming another class's instance gets only its
  own class frozen. CI runs them in their own job (`contain-e2e`), and checks that the
  wheel ships the catalog and playbook files.

### Fixed

- `Responder.contain()` sent `{"principal": ...}`, a body the broker's `/v1/freeze`
  refuses (it takes `agent_instance` or `agent_class`, extra fields forbidden), so the
  Phase 0 containment call could never have succeeded. It now sends
  `{"agent_class", "reason"}`. `Responder.step_up()` posted to a broker route that does
  not exist; it is gone (see C2.5 above).

## 0.4.4 — 2026-12-13 — enforce mode holds unlabeled tool calls; the broker's hold check

A patch version, as chosen for this release (0.5.0 is the release that removes the `agentdr`
aliases). Shadow, the default, still acts on nothing: what changes there is what is recorded
(unlabeled steps no longer say `read_only`, holds are recorded) and two new endpoints.

### Added (the broker's hold check)

- `POST /v1/check` (role `ingest`): the hold question without recording a step, for the
  authz-broker's pre-decision hold check. Runs the stateless tier-1 rules only (no
  session graph, rate counters, judge or alert) and writes one signed `check` record, so
  each broker decision is recorded once (from the broker feed) instead of twice. Holds
  from checks are listed by `GET /v1/holds`; `GET /v1/stats` counts `checked`.
- Broker feed records now read the caller's `context.consequence` label (an amount still
  makes a step financial; an unknown label is unlabeled) and, when the broker ran its
  hold check, the sink trust and data sensitivity it sent, so exfiltration through the
  broker is detected and alerted on the recorded step.

### Changed

- **Unlabeled tool calls are held in enforce mode (DEC-07).** A step whose emitter set
  no consequence used to default to `read_only` (the model default, both normalizers,
  and every broker decision without an amount), so in enforce mode an unclassified call
  would have proceeded: fail-open on exactly the calls nobody classified. The
  consequence is now left unset (unlabeled), and in enforce mode an unlabeled
  `tool_call` is held for a verdict, the same as an irreversible one. An unknown
  consequence value is still refused (422).
- Signed `agent_event` records of unlabeled steps no longer carry
  `consequence: read_only`; the field is absent. The tier-3 judge is told
  `consequence: unlabeled`. Tier-1/2 detection rules are unchanged: an unlabeled step
  still does not count as consequential for `indirect_injection`,
  `unauthorized_action` or `multi_agent_cascade`.
- The console shows `consequence: unlabeled` on a tool call with no label.
- A step pulled from a feed writes no `hold` ledger record (it can never be held, and the
  broker's check records its hold); it is counted as `feed_would_hold`.

### Added

- Every ingest answer carries a `disposition` (`action`, `mode`, `inline`,
  `would_hold`, `reasons`). In enforce mode an inline ingest is `hold` for an
  unlabeled tool call, an `irreversible` or `financial` step, or an `exfiltration`
  detection. Shadow (still the default) never holds and reports `would_hold`. Steps
  pulled from the broker feed or routing log have already happened and are never
  reported as held (`inline: false`). Each inline step with a reason gets a signed
  `hold` ledger record, listed by `GET /v1/holds` (auditor, operator) and counted in
  `GET /v1/stats` as `held` / `would_hold`. See OPERATIONS.md, "Holds".

## 0.4.3 — 2026-12-11 — the README installs the release it ships with

### Fixed

- The README at v0.4.2 still downloaded the v0.4.0 `install.sh`, verified the 0.4.0
  image and said "Released: 0.4.0", so anyone following it installed a version without
  the 0.4.1 and 0.4.2 fixes for forged caller identities. The README now names 0.4.3
  throughout, and a test (`tests/test_install.py`) fails CI when the README or `docs/`
  name any release other than `__version__`: every `releases/download/v…/` link, every
  `bulletproof-agentxdr:<x.y.z>` image tag and the "Released" line. A version bump that
  leaves the README behind now fails CI.

No behavior change: apart from the version string (reported by `/health`, the node
document and `--version`), the image is built from the same source as 0.4.2.

## 0.4.2 — 2026-12-11 — unbound did:key callers are not filed under the agent they name

### Fixed

- 0.4.1 still filed one kind of forged call under the agent it named: a proof that
  verifies but whose identity is not bound to the class it claims. Anyone can mint a
  `did:key` and sign a valid proof naming any agent; the broker denies it as
  `identity not bound to agent class` with `verified: true`. Those steps (the details
  `agent class is not enrolled in policy`, `verified identity is not bound to this agent
  class`, `agent card attests a different agent class`) are now filed under
  `unverified:<named instance>` too. This is the broker's own attribution rule
  (bulletproof-authz-broker `attribution.attributable`, PR #12). A bound identity denied
  only for its version keeps its instance and adds no class fingerprint, as before.
- A claimed instance that already starts with `unverified:` is not prefixed twice.

## 0.4.1 — 2026-12-11 — unverified callers are not filed under the agent they name

### Fixed

- A broker decision whose caller's identity proof did not verify (the broker records
  `principal.identity.verified: false`) was filed under the agent instance the caller
  *claimed*. Anyone able to reach a policy enforcement point could send forged
  `X-AAB-Principal` headers naming a real agent and have the denied steps raise
  detections and alerts against that agent and feed its baseline. Such a step is now
  filed under `unverified:<named instance>`, adds no class fingerprint, and is still
  recorded and detected on, so impersonation attempts stay visible. A verified identity
  the broker found not bound to its claimed class keeps its instance but adds no class
  fingerprint. Records without the flag (other emitters) are read as before.
- A broker record whose `principal` is not an object is skipped and counted as
  unmappable, with a clear error.

### Added

- The broker's `aab-principal-v1` contract vectors (bulletproof-authz-broker 07e41f9), vendored
  in `tests/fixtures/aab-principal-v1/` and pinned to the published sha256. AgentXDR neither
  signs nor verifies `X-AAB-Principal` (its `_core` has no JWS code, so the broker's
  list-valued `alg`/`kid` crash cannot occur here); the vectors are used as the principals a
  broker decision can carry, and every one of the 28 is checked to be filed correctly.

## 0.4.0 — 2026-12-11 — renamed to AgentXDR

AgentDR is now AgentXDR (agent extended detection and response): "AgentDR" read as
disaster recovery. Behavior is unchanged.

### Changed

- Package `agentdr` → `agentxdr` (`src/agentxdr/`); distribution `bulletproof-agentdr` →
  `bulletproof-agentxdr`.
- CLI `agentdr` → `agentxdr`.
- Environment prefix `AGENTDR_*` → `AGENTXDR_*`; default data dir `.agentdr` → `.agentxdr`.
- Image `ghcr.io/bulletproofsoftwareai/bulletproof-agentdr` →
  `ghcr.io/bulletproofsoftwareai/bulletproof-agentxdr`, signed by the
  `BulletproofSoftwareAI/bulletproof-agentxdr` release workflow.
- Repository `BulletproofSoftwareAI/bulletproof-agentdr` → `BulletproofSoftwareAI/bulletproof-agentxdr`.
- Node document `/.well-known/agentdr-node.json` → `/.well-known/agentxdr-node.json`
  (`"component": "agentxdr"`); `health/v1` `"name": "agentxdr"`.
- Alert webhook events are `type: agentxdr.alert`, `source: agentxdr` (were `agentdr.alert`,
  `agentdr`); update any event-router rule that matched the old type.

### Not renamed

- Memgraph labels (`AgentDRAgent`, `AgentDRStep`, `AgentDRTainted`, `AgentDREvent`): they are
  stored data in a shared graph, and renaming them would cut off existing correlation.
- The `adr_` token prefix and the ledger format: issued tokens and existing ledgers keep working.

### Upgrading a v0.3.0 Docker install

The compose project, volume and home are now `agentxdr`, `agentxdr-data` and `~/agentxdr`, so
`install.sh` sets up a new node. To keep the v0.3.0 node's keys, tokens and ledger, copy its
volume first, then install:

```bash
docker compose -f ~/agentdr/compose.yaml down
docker volume create agentxdr_agentxdr-data
docker run --rm -v agentdr_agentdr-data:/from -v agentxdr_agentxdr-data:/to \
  --entrypoint sh ghcr.io/bulletproofsoftwareai/bulletproof-agentdr:0.3.0 -c 'cp -a /from/. /to/'
sh install.sh   # finds the copied node.key and keeps it
```

Rename the `AGENTDR_*` settings in `~/agentdr/.env` to `AGENTXDR_*` in `~/agentxdr/.env`:
compose passes only the new names into the container.

### Kept until 0.5.0

- The `agentdr` import package (a deprecated alias of `agentxdr`; importing it warns) and
  the `agentdr` command.
- `AGENTDR_*` variables, read when the matching `AGENTXDR_*` one is unset.
- An existing `.agentdr` data dir, used when `.agentxdr` does not exist.
- `/.well-known/agentdr-node.json`, serving the same document as the new path.

Images v0.1.0–v0.3.0 stay at `ghcr.io/bulletproofsoftwareai/bulletproof-agentdr`, signed
under the old repository identity
(`^https://github.com/BulletproofSoftwareAI/bulletproof-agentdr/\.github/workflows/release\.yml@refs/tags/v`).

## 0.3.0 — 2026-12-11 — standalone install, signed image, health/v1

AgentDR installs and runs on its own (the Bulletproof standalone-tools plan).

### Added

- `install.sh`: one command installs and starts AgentDR with Docker compose, checks the image
  signature when cosign is present, prints the first tokens once, and re-runs as an upgrade
  that keeps the data. `compose.yaml` publishes on loopback only, read-only, all capabilities
  dropped, no-new-privileges.
- Release workflow (`.github/workflows/release.yml`): on a published release it scans the
  image with trivy (a fixable HIGH or CRITICAL fails the release), pushes amd64 and arm64 to
  `ghcr.io/bulletproofsoftwareai/bulletproof-agentdr`, signs the digest keyless with cosign,
  attests an SPDX SBOM, and attaches `install.sh`, `compose.yaml`, the SBOM, the digest and
  `SHA256SUMS` to the release. Actions pinned by commit, each at least 14 days old.
- `GET /health` speaks the draft `health/v1` contract: `status` ok/degraded/down with one
  check per dependency (ledger required; judge, feeds and webhook optional: `off`, `ok` or
  `degraded`, never `down`); 503 only when down. `ok` and `mode` stay for older readers.

### Changed

- The image: base pinned by digest (python 3.12.16-slim-bookworm, 2026-11-24), Debian security
  updates applied at build, non-root user 10001, state on the `/data` volume, a HEALTHCHECK,
  and the package installed non-editable.

## 0.2.0 — 2026-12-11 — feed pullers

AgentDR now reads the suite's own traffic: `agentdr serve` pulls the broker's decision feed and
event-router's routing log in the background. Still shadow only.

### Added

- Feed pullers (`agentdr.collector.feeds`), on when `AGENTDR_BROKER_URL` or the new
  `AGENTDR_ROUTER_URL` is set: the broker's `GET /v1/feed?after_seq=` and event-router's
  `GET /events?after_id=`. Each feed resumes from its cursor in `<data dir>/feeds.json`, saved
  after every page and advanced row by row, so a restart or a failed ingest neither skips nor
  repeats a step. Unmappable rows are skipped and counted; an unreachable feed is counted and
  retried, and never stops the node. Per-feed counters are in `GET /v1/stats` under `feeds`.
- Broker decisions map to agent steps: one agent instance's decisions are a session, a tainted
  request is tool-content origin, an amount is financial, the resource classification is the
  data sensitivity, and a delegated decision names the agent of its parent decision.
- `AGENTDR_ROUTER_URL`, `AGENTDR_ROUTER_TOKEN`, `AGENTDR_FEED_INTERVAL_S`.

### Fixed

- The Phase-0 broker poller read an `events` key; the broker's feed answers `records`, so it
  would have read nothing. It was never started, so no data was lost; it is replaced by the
  puller above, and a feed body without its list is now an error, not an empty page.
- Ingest is serialized. The HTTP ingest routes already ran concurrently in the server's
  threadpool, and the correlation graph and session state they update are not thread-safe.

## 0.1.0 — 2026-12-11 — first release

The agent detection-and-response control plane, phases 0 and 1 of [docs/PRD.md](docs/PRD.md).
Shadow only: detections are measured and recorded, nothing acts. Response (phase 2) is not in
this release.

### Collector and ledger (phase 0)

- Ingest of event-router events (`POST /v1/ingest/router`) and OTel GenAI spans
  (`POST /v1/ingest/otel`), normalized to one canonical agent-event with identity,
  delegation, provenance (`origin`), consequence, sink trust and data sensitivity.
  Malformed events return 422.
- Signed, hash-chained SQLite ledger (Ed25519 node key), with feed, record lookup and
  `agentdr verify-ledger`. Reads and appends are serialized on the shared connection, so
  concurrent API reads cannot fail mid-append.
- Content minimization: prompt and completion text never reaches the ledger. `gen_ai.*`
  values outside a metadata allowlist are replaced by `hmac-sha256:` digests under a
  per-node key.
- Bearer tokens stored only as SHA-256 hashes, compared in constant time, with roles
  `ingest`, `auditor` and `operator`. With no tokens file every protected endpoint answers 401.
- `agentdr init node`, `agentdr serve`, `agentdr token create`.

### Detection (phase 1)

- A versioned catalog (`detect/catalog.yaml`) of the PRD's 9 behaviors; every detection
  record carries the catalog version and its framework mapping.
- Tier 1 (deterministic, per event): injection by provenance, scope violation, excessive
  agency, exfiltration, secret in content (pattern name only is recorded).
- Tier 2 (session and baseline): runaway loop, call-rate spike, memory poisoning,
  multi-agent cascade. Baselines are keyed to an agent/model fingerprint.
- Tier 3 (local LLM judge over Ollama): risk-triggered, prompt-hardened, closed reason enum.
  Plaintext is read in memory only; only the verdict, reason code and content digest are
  signed. Fail-open: an unreachable judge never blocks ingest and is counted as
  `judge_unavailable`.
- Judge provenance gate: on steps whose origin is `user`, the judge's `indirect_injection`
  and `goal_drift` verdicts are dropped. A missing or unknown origin keeps them (fail closed).
- One detection per signal per step: when several tiers raise the same signal, one
  detection is recorded with the highest severity and confidence and the contributing tiers
  in `tiers` (for example `[1, 3]`).
- Correlation graph behind one interface: in-memory by default, Memgraph when
  `AGENTDR_MEMGRAPH_URI` is set (optional `memgraph` extra).
- Alerts: detections at or above `AGENTDR_ALERT_THRESHOLD` become signed `alert` records,
  served at `GET /v1/alerts`, with an optional webhook in the event-router wire shape.
- A broker feed poller (`collector.sources.poll_broker_feed`, paging with `after_seq`) and a
  thin broker client for freeze and escalations (`respond.Responder`). Neither is started by
  `agentdr serve` yet; wiring them in is phase 2.

### Analyst console

- `/console`: read-only and token-gated (auditor or operator). Status tiles, alerts by
  severity, a per-session timeline with each step's detections, and the catalog. Built only
  on the read APIs and served under a strict Content-Security-Policy with no inline script or
  style; every value renders as text.

### Packaging

- Hash-pinned `requirements.txt` compiled from `requirements.in`; every pin was uploaded to
  PyPI at least 14 days before this release (compiled with `--exclude-newer 2026-11-27`).
- `cryptography` on the suite's line (`>=50.0.2,<51.0`).
- Dockerfile installing from the hash-pinned requirements; CI on GitHub Actions.
