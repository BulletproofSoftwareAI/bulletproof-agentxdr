#!/usr/bin/env bash
# C2.4 end to end: memory rollback against a throwaway bulletproof-memory stack.
#
# Starts three containers that share one network namespace (no Docker network is
# created; they reach each other on 127.0.0.1 inside it):
#   <prefix>-qdrant   Qdrant, no volume; it owns the namespace and publishes the bridge
#   <prefix>-embed    a deterministic embedding stub (scripts/e2e/embed_stub.py)
#   <prefix>-memory   the bulletproof-memory MCP server with its governance bridge,
#                     published on a random loopback port, with an access policy of
#                     three bridge principals (keys generated here, never printed):
#                       agentxdr          read + rollback (what AgentXDR's key needs)
#                       agentxdr-nogrant  read only (negative control)
#                       writer            agent (read + write): plants and recalls
# then runs tests/test_memory_rollback_e2e.py against it and removes everything it
# started, whatever the outcome.
#
# Needs docker, curl and a memory server image with the rollback API (memory AMG P2
# item 15) and per-principal access (item 16), given as MEMORY_IMAGE, e.g. one built
# from a bulletproof-memory checkout:
#   docker build -t bpm-mcp-server:e2e <bulletproof-memory>/packages/mcp-server
#   MEMORY_IMAGE=bpm-mcp-server:e2e bash scripts/memory-rollback-e2e.sh
# Optional: E2E_PREFIX (container name prefix, default axdr-mem-e2e), QDRANT_IMAGE,
# STUB_IMAGE (any image with python3), PYTHON (runs pytest; default python3).
# Extra arguments go to pytest.
set -euo pipefail
cd "$(dirname "$0")/.."

: "${MEMORY_IMAGE:?set MEMORY_IMAGE to a bulletproof-memory mcp-server image with rollback and access control}"
PREFIX="${E2E_PREFIX:-axdr-mem-e2e}"
case "$PREFIX" in *[!a-z0-9-]*|"") echo "E2E_PREFIX must be lower-case letters, digits and '-'" >&2; exit 2;; esac
QDRANT_IMAGE="${QDRANT_IMAGE:-qdrant/qdrant:v1.20.3}"
STUB_IMAGE="${STUB_IMAGE:-python:3.12-slim}"
PYTHON="${PYTHON:-python3}"
NS="container:$PREFIX-qdrant"
WORK="$(mktemp -d "${TMPDIR:-/tmp}/axdr-mem-e2e.XXXXXX")"

# Removes only what this script starts (a run killed before its trap may have left them).
remove_ours() {
  docker rm -f "$PREFIX-memory" "$PREFIX-embed" "$PREFIX-qdrant" >/dev/null 2>&1 || true
}
trap 'remove_ours; rm -rf "$WORK"' EXIT
remove_ours

rand() { "$PYTHON" -c 'import secrets; print(secrets.token_hex(24))'; }
umask 077
{
  echo "GOVERNANCE_API_KEY=$(rand)"
  echo "BPM_E2E_AGENTXDR_KEY=$(rand)"
  echo "BPM_E2E_NOGRANT_KEY=$(rand)"
  echo "BPM_E2E_WRITER_KEY=$(rand)"
} > "$WORK/keys.env"
mkdir "$WORK/policy"
cat > "$WORK/policy/access-policy.json" <<'JSON'
{
  "version": 1,
  "name": "agentxdr-memory-rollback-e2e",
  "stdio_principal": "writer",
  "principals": {
    "agentxdr": {"description": "AgentXDR's rollback playbook: rollback retire and undo, and reads.",
                 "grants": ["read", "rollback"], "key_env": "BPM_E2E_AGENTXDR_KEY"},
    "agentxdr-nogrant": {"description": "Negative control: a known key with no rollback grant.",
                         "grants": ["read"], "key_env": "BPM_E2E_NOGRANT_KEY"},
    "writer": {"description": "Plants and recalls the test memories.",
               "grants": ["agent"], "key_env": "BPM_E2E_WRITER_KEY"}
  }
}
JSON
# The server refuses a policy file that group or others can write; the container
# user (uid 1000) must be able to read it.
chmod 755 "$WORK" "$WORK/policy"
chmod 644 "$WORK/policy/access-policy.json"

docker run -d --name "$PREFIX-qdrant" -p 127.0.0.1::5681 "$QDRANT_IMAGE" >/dev/null
docker run -d --name "$PREFIX-embed" --network "$NS" \
  -v "$PWD/scripts/e2e/embed_stub.py:/stub/embed_stub.py:ro" "$STUB_IMAGE" python3 /stub/embed_stub.py >/dev/null

for _ in $(seq 1 60); do
  docker run --rm --network "$NS" "$STUB_IMAGE" python3 -c \
    "import urllib.request as u; u.urlopen('http://127.0.0.1:6333/readyz', timeout=1); u.urlopen('http://127.0.0.1:11434/api/tags', timeout=1)" \
    >/dev/null 2>&1 && break
  sleep 1
done

docker run --rm --network "$NS" -e QDRANT_URL="http://127.0.0.1:6333" --entrypoint node "$MEMORY_IMAGE" \
  dist/store-init.js qdrant >/dev/null

docker run -d --name "$PREFIX-memory" --network "$NS" --env-file "$WORK/keys.env" \
  -e QDRANT_URL="http://127.0.0.1:6333" -e OLLAMA_URL="http://127.0.0.1:11434" \
  -e GOVERNANCE_HTTP_PORT=5681 -e GOVERNANCE_BIND_ADDR=0.0.0.0 -e RERANK_ENABLED=false \
  -e BPM_ACCESS_POLICY=/policy/access-policy.json -v "$WORK/policy:/policy:ro" \
  "$MEMORY_IMAGE" >/dev/null
PORT="$(docker port "$PREFIX-qdrant" 5681/tcp | head -1 | sed 's/.*://')"
export AGENTXDR_MEMORY_E2E_URL="http://127.0.0.1:$PORT"

set -a
# shellcheck disable=SC1091
. "$WORK/keys.env"
set +a
export AGENTXDR_MEMORY_E2E_KEY="$BPM_E2E_AGENTXDR_KEY"
export AGENTXDR_MEMORY_E2E_NOGRANT_KEY="$BPM_E2E_NOGRANT_KEY"
export AGENTXDR_MEMORY_E2E_WRITER_KEY="$BPM_E2E_WRITER_KEY"
unset GOVERNANCE_API_KEY BPM_E2E_AGENTXDR_KEY BPM_E2E_NOGRANT_KEY BPM_E2E_WRITER_KEY

ready=0
for _ in $(seq 1 90); do
  code="$(curl -s -o /dev/null -w '%{http_code}' -m 2 -X POST "$AGENTXDR_MEMORY_E2E_URL/memory/rollback" \
    -H 'Content-Type: application/json' -H "x-api-key: $AGENTXDR_MEMORY_E2E_KEY" -d '{"operation":"list"}' || true)"
  [ "$code" = "200" ] && { ready=1; break; }
  sleep 1
done
if [ "$ready" != 1 ]; then
  echo "memory bridge did not come up; the last lines of its log:" >&2
  docker logs --tail 30 "$PREFIX-memory" 2>&1 | grep -v -i -E 'key|token|secret' >&2 || true
  exit 1
fi

AGENTXDR_MEMORY_E2E_REQUIRED=1 "$PYTHON" -m pytest -q tests/test_memory_rollback_e2e.py "$@"
