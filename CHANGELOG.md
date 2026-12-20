# Changelog

All notable changes to `bulletproof-agentxdr` are recorded here. The project follows
[Semantic Versioning](https://semver.org/). The version has one source,
`src/agentxdr/__init__.py` (`__version__`); `pyproject.toml` reads it.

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
