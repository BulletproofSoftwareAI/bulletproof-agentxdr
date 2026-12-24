# Security — accepted risk

Known limits of the current version.

- **Single node key, local file.** Fine per node; federation and key rotation
  come with `bulletproof-core`. The same holds for `privacy.key`: rotating it
  breaks digest equality with records written before the rotation.
- **Token changes need a restart.** `tokens.yaml` is read at startup; there is
  no revocation endpoint yet. Remove the entry and restart to revoke.
- **SQLite triggers are a second line, not the first.** The hash chain is what
  makes tampering *detectable*; the triggers only make casual edits fail.
- **The detector is attack surface.** The LLM judge is itself injectable and
  over-triggers on security vocabulary. Mitigations in place: it runs only on
  high-consequence or already-flagged steps, content is fenced as data, the
  reply must be an enum-only JSON verdict, its injection and drift verdicts
  are ignored on user-origin steps (kept when origin is unknown), and
  shadow is the default mode. In enforce mode a judge verdict alone never
  freezes an agent, but its data-exfiltration verdict can hold a step.
- **The judge sees plaintext, in memory.** On risky steps the judge receives
  prompt/tool content during ingest; the session objective for goal drift is
  held in memory (bounded, 1 h TTL). Nothing it sees is persisted, so old
  sessions cannot be re-judged. A remote `AGENTXDR_JUDGE_URL` would send that
  content off the host — use a local model.
- **Behavioral thresholds, not learned baselines.** Runaway-loop rate and
  repeat thresholds are catalog values keyed by agent/model fingerprint and
  kept in memory (reset on restart). Learned per-fingerprint baselines
  (vector store) are later work.
- **The Memgraph backend grows without bound.** Step, event and taint nodes
  are not expired yet; prune `AgentDR*` nodes on a schedule for long-running
  deployments. The in-memory graph is bounded (most recent 10,000 sessions).
- **Credential patterns are a fixed list.** `detect/engine.py` covers common
  token shapes; anything else relies on the judge's `credential_exposure`.
- **Catalog mappings are framework-level.** `maps_to` follows the PRD
  ("OWASP LLM01; ATLAS"); technique-level ATLAS ids are added only once
  checked against the ATLAS matrix.
- **The ledger self-reports its emitter.** Trust comes from signing at the
  runtime wrapper; an agent must never be the emitter of its own records. An
  `ingest` token proves the caller is a configured collector, not that the
  event it sends is true.
- **Minimization covers `gen_ai.*` only.** Other free-form attributes are not
  carried into the ledger today; any future pass-through must go through
  `agentxdr.privacy` first. The typed identity fields (`agent_id`, `principal`,
  `token_id`, `scope`) and `tool` are kept verbatim because identity-bound
  containment needs them — a `principal` may be a person's identifier.

## Closed

- ~~Ingest is unauthenticated.~~ Bearer-token auth with roles (`ingest`,
  `auditor`, `operator`), hashes only, fail-closed without a tokens file —
  `agentxdr/auth.py`, `tests/test_auth.py`.
- ~~No PII minimization.~~ Content-bearing `gen_ai.*` attributes are replaced
  by keyed HMAC-SHA256 digests before signing — `agentxdr/privacy.py`,
  `tests/test_privacy.py` (asserts plaintext is absent from the ledger file).
