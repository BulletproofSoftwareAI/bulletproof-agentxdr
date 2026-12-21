#!/usr/bin/env bash
# C2.4 end to end: memory rollback against a throwaway bulletproof-memory stack.
#
# Starts three containers that share one network namespace (no Docker network is
# created; they reach each other on 127.0.0.1 inside it), each named
# <prefix>-<role>-<run id> and labelled with this run's id:
#   qdrant   Qdrant, no volume; it owns the namespace and publishes the bridge
#   embed    a deterministic embedding stub (scripts/e2e/embed_stub.py)
#   memory   the bulletproof-memory MCP server with its governance bridge,
#            published on a random loopback port, with an access policy of four
#            bridge principals (keys generated here, never printed or put on a
#            command line):
#              agentxdr          read + rollback (what AgentXDR's key needs)
#              agentxdr-nogrant  read only (negative control)
#              agentxdr-scoped   read + rollback, limited to projects (negative control)
#              writer            agent (read + write): plants and recalls
# then runs tests/test_memory_rollback_e2e.py against it. On exit it removes exactly
# the containers this run started (by id), whatever the outcome.
#
# Needs docker and a memory server image with the rollback API (memory AMG P2 item
# 15) and per-principal access (item 16), given as MEMORY_IMAGE, e.g. one built from
# a bulletproof-memory checkout:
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
RUN="$("$PYTHON" -c 'import secrets; print(secrets.token_hex(4))')"
LABEL="io.bulletproof.agentxdr.e2e-run=$RUN"
WORK="$(mktemp -d "${TMPDIR:-/tmp}/axdr-mem-e2e.XXXXXX")"
STARTED=()

# Removes only the containers this run started, by the ids `docker run` returned.
remove_ours() {
  if [ "${#STARTED[@]}" -gt 0 ]; then
    docker rm -f "${STARTED[@]}" >/dev/null 2>&1 || true
  fi
}
trap 'remove_ours; rm -rf "$WORK"' EXIT

# start VAR ROLE [docker run args...]: start a detached container and keep its id.
start() {
  local var="$1" role="$2" id
  shift 2
  id="$(docker run -d --name "$PREFIX-$role-$RUN" --label "$LABEL" "$@")"
  STARTED+=("$id")
  printf -v "$var" '%s' "$id"
}

rand() { "$PYTHON" -c 'import secrets; print(secrets.token_hex(24))'; }
umask 077
{
  echo "GOVERNANCE_API_KEY=$(rand)"
  echo "BPM_E2E_AGENTXDR_KEY=$(rand)"
  echo "BPM_E2E_NOGRANT_KEY=$(rand)"
  echo "BPM_E2E_SCOPED_KEY=$(rand)"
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
    "agentxdr-scoped": {"description": "Negative control: the rollback grant, limited to projects.",
                        "grants": ["read", "rollback"], "projects": ["only-this-project"],
                        "key_env": "BPM_E2E_SCOPED_KEY"},
    "writer": {"description": "Plants and recalls the test memories.",
               "grants": ["agent"], "key_env": "BPM_E2E_WRITER_KEY"}
  }
}
JSON
# The server refuses a policy file that group or others can write; the container
# user (uid 1000) must be able to read it.
chmod 755 "$WORK" "$WORK/policy"
chmod 644 "$WORK/policy/access-policy.json"

set -a
# shellcheck disable=SC1091
. "$WORK/keys.env"
set +a
if [ "${GITHUB_ACTIONS:-}" = "true" ]; then  # mask the generated keys in any CI log line
  for v in "$GOVERNANCE_API_KEY" "$BPM_E2E_AGENTXDR_KEY" "$BPM_E2E_NOGRANT_KEY" "$BPM_E2E_SCOPED_KEY" \
           "$BPM_E2E_WRITER_KEY"; do
    echo "::add-mask::$v"
  done
fi

# fail MESSAGE: a fixed diagnostic (container states only; no logs, which could hold a key).
fail() {
  echo "$1" >&2
  local id
  for id in "${STARTED[@]}"; do
    docker inspect -f '{{.Name}} {{.State.Status}} exit={{.State.ExitCode}}' "$id" >&2 2>/dev/null || true
  done
  exit 1
}

start QDRANT qdrant -p 127.0.0.1::5681 "$QDRANT_IMAGE"
NS="container:$QDRANT"
start EMBED embed --network "$NS" \
  -v "$PWD/scripts/e2e/embed_stub.py:/stub/embed_stub.py:ro" "$STUB_IMAGE" python3 /stub/embed_stub.py

up=0
for _ in $(seq 1 60); do
  if docker run --rm --label "$LABEL" --network "$NS" "$STUB_IMAGE" python3 -c \
    "import urllib.request as u; u.urlopen('http://127.0.0.1:6333/readyz', timeout=1); u.urlopen('http://127.0.0.1:11434/api/tags', timeout=1)" \
    >/dev/null 2>&1; then up=1; break; fi
  sleep 1
done
[ "$up" = 1 ] || fail "Qdrant or the embedding stub did not come up"

docker run --rm --label "$LABEL" --network "$NS" -e QDRANT_URL="http://127.0.0.1:6333" --entrypoint node \
  "$MEMORY_IMAGE" dist/store-init.js qdrant >/dev/null || fail "store init failed"

start MEMORY memory --network "$NS" --env-file "$WORK/keys.env" \
  -e QDRANT_URL="http://127.0.0.1:6333" -e OLLAMA_URL="http://127.0.0.1:11434" \
  -e GOVERNANCE_HTTP_PORT=5681 -e GOVERNANCE_BIND_ADDR=0.0.0.0 -e RERANK_ENABLED=false \
  -e BPM_ACCESS_POLICY=/policy/access-policy.json -v "$WORK/policy:/policy:ro" "$MEMORY_IMAGE"
PORT="$(docker port "$QDRANT" 5681/tcp | head -1 | sed 's/.*://')"
export AGENTXDR_MEMORY_E2E_URL="http://127.0.0.1:$PORT"
export AGENTXDR_MEMORY_E2E_KEY="$BPM_E2E_AGENTXDR_KEY"
export AGENTXDR_MEMORY_E2E_NOGRANT_KEY="$BPM_E2E_NOGRANT_KEY"
export AGENTXDR_MEMORY_E2E_SCOPED_KEY="$BPM_E2E_SCOPED_KEY"
export AGENTXDR_MEMORY_E2E_WRITER_KEY="$BPM_E2E_WRITER_KEY"
unset GOVERNANCE_API_KEY BPM_E2E_AGENTXDR_KEY BPM_E2E_NOGRANT_KEY BPM_E2E_SCOPED_KEY BPM_E2E_WRITER_KEY

# The bridge is up when AgentXDR's principal can list rollbacks. The key is read from
# the environment, never put on a command line.
"$PYTHON" - <<'PY' || fail "the memory bridge did not come up"
import json, os, time, urllib.request
req = urllib.request.Request(os.environ["AGENTXDR_MEMORY_E2E_URL"] + "/memory/rollback", method="POST",
                             data=json.dumps({"operation": "list"}).encode(),
                             headers={"Content-Type": "application/json",
                                      "x-api-key": os.environ["AGENTXDR_MEMORY_E2E_KEY"]})
for _ in range(90):
    try:
        with urllib.request.urlopen(req, timeout=2) as r:
            if r.status == 200:
                raise SystemExit(0)
    except SystemExit:
        raise
    except Exception:
        pass
    time.sleep(1)
raise SystemExit(1)
PY

AGENTXDR_MEMORY_E2E_REQUIRED=1 "$PYTHON" -m pytest -q tests/test_memory_rollback_e2e.py "$@"
