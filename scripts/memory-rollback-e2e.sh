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
#            command line; the memory container gets them through an env file,
#            so its `docker inspect` shows them while it exists, and pytest gets
#            the four it uses through its environment):
#              agentxdr          read + rollback (what AgentXDR's key needs)
#              agentxdr-nogrant  read only (negative control)
#              agentxdr-scoped   read + rollback, limited to projects (negative control)
#              writer            agent (read + write): plants and recalls
# then runs tests/test_memory_rollback_e2e.py against it. On exit, interrupt or
# termination it removes the containers this run created, by the ids Docker wrote
# to this run's --cidfile files (the short-lived store-init container included),
# whatever the outcome; it never removes a container by name or label.
#
# Needs docker and a memory server image with the rollback API (memory AMG P2 item
# 15) and per-principal access (item 16), given as MEMORY_IMAGE, e.g. one built from
# a bulletproof-memory checkout:
#   docker build -t bpm-mcp-server:e2e <bulletproof-memory>/packages/mcp-server
#   MEMORY_IMAGE=bpm-mcp-server:e2e bash scripts/memory-rollback-e2e.sh
# Optional: E2E_PREFIX (container name prefix, default axdr-mem-e2e), QDRANT_IMAGE,
# STUB_IMAGE (any image with python3), PYTHON (runs pytest; default python3).
# Extra arguments go to pytest. On macOS the policy folder is made under TMPDIR,
# which Docker Desktop shares by default.
set -euo pipefail
set +x  # never trace: the key lines below must not reach stderr
cd "$(dirname "$0")/.."

: "${MEMORY_IMAGE:?set MEMORY_IMAGE to a bulletproof-memory mcp-server image with rollback and access control}"
PREFIX="${E2E_PREFIX:-axdr-mem-e2e}"
SAVED_LC_ALL="${LC_ALL-}"; LC_ALL=C  # ASCII ranges in the pattern below
case "$PREFIX" in
  -*|*[!a-z0-9-]*|"") echo "E2E_PREFIX must be lower-case letters, digits and '-', not starting with '-'" >&2; exit 2;;
esac
if [ -n "$SAVED_LC_ALL" ]; then LC_ALL="$SAVED_LC_ALL"; else unset LC_ALL; fi
QDRANT_IMAGE="${QDRANT_IMAGE:-qdrant/qdrant:v1.20.3@sha256:688a2aad51c5d5321b475f797ba54d706c712988b80a20d4a56bc70b321f3649}"
STUB_IMAGE="${STUB_IMAGE:-python:3.12-slim@sha256:d348349087e79cfc52b4a3eda389c62ff9cee8f71f01cafb9e0f4e3e7eb70c14}"
PYTHON="${PYTHON:-python3}"
RUN="$("$PYTHON" -c 'import secrets; print(secrets.token_hex(4))')"
LABEL="io.bulletproof.agentxdr.e2e-run=$RUN"
WORK="$(mktemp -d "${TMPDIR:-/tmp}/axdr-mem-e2e.XXXXXX")"
mkdir -m 700 "$WORK/cid"  # whatever the caller's umask: only this run writes the ids it removes
mkdir -m 700 "$WORK/secret"  # the key file lives here; $WORK itself is opened up for the policy mount
STARTED=()
# The bridge is on loopback: never send its keys through a configured HTTP proxy.
export NO_PROXY="127.0.0.1,localhost${NO_PROXY:+,$NO_PROXY}"
export no_proxy="$NO_PROXY"

# Removes only the containers this run created: Docker writes each id to its
# --cidfile as it creates the container, so a signal between create and start
# does not leave one unknown (a signal inside the docker CLI itself, before it
# writes the file, still can).
remove_ours() {
  local f
  STARTED=()
  # Newest first: the containers sharing qdrant's network namespace go before it.
  for f in "$WORK"/cid/init "$WORK"/cid/memory "$WORK"/cid/embed "$WORK"/cid/qdrant; do
    if [ -s "$f" ]; then STARTED+=("$(cat "$f")"); fi
  done
  local id left=0 said
  if [ "${#STARTED[@]}" -gt 0 ]; then
    docker rm -f "${STARTED[@]}" >/dev/null 2>&1 || true
    for id in "${STARTED[@]}"; do  # unless Docker says it is gone, it is reported and fails the run
      said="$(docker container inspect "$id" 2>&1 >/dev/null || true)"
      case "$said" in
        *[Nn]"o such container"*) ;;  # Docker and Podman spellings
        *) echo "could not confirm container ${id:0:12} is removed; check with: docker rm -f ${id:0:12}" >&2
           left=1;;
      esac
    done
  fi
  return "$left"
}
on_exit() {
  local rc=$?
  remove_ours || rc=1
  rm -rf "$WORK"
  exit "$rc"
}
trap on_exit EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

# start VAR ROLE [docker create args...]: create a container (its id goes to this run's
# cidfile), then start it, so one that is created but fails to start is still removed.
start() {
  local var="$1" role="$2" id
  shift 2
  id="$(docker create --cidfile "$WORK/cid/$role" --name="$PREFIX-$role-$RUN" --label "$LABEL" "$@")"
  printf -v "$var" '%s' "$id"
  docker start "$id" >/dev/null
}

# fail MESSAGE: a fixed diagnostic (container states only; no logs, which could hold a key).
fail() {
  echo "$1" >&2
  local f
  for f in "$WORK"/cid/*; do
    if [ -s "$f" ]; then
      docker inspect -f '{{.Name}} {{.State.Status}} exit={{.State.ExitCode}}' "$(cat "$f")" >&2 2>/dev/null || true
    fi
  done
  exit 1
}

rand() { "$PYTHON" -c 'import secrets; print(secrets.token_hex(24))'; }
umask 077
KEY_OPERATOR="$(rand)"
KEY_AGENTXDR="$(rand)"
KEY_NOGRANT="$(rand)"
KEY_SCOPED="$(rand)"
KEY_WRITER="$(rand)"
if [ "${GITHUB_ACTIONS:-}" = "true" ]; then  # mask the generated keys in any CI log line
  for v in "$KEY_OPERATOR" "$KEY_AGENTXDR" "$KEY_NOGRANT" "$KEY_SCOPED" "$KEY_WRITER"; do
    echo "::add-mask::$v"
  done
fi
{
  echo "GOVERNANCE_API_KEY=$KEY_OPERATOR"
  echo "BPM_E2E_AGENTXDR_KEY=$KEY_AGENTXDR"
  echo "BPM_E2E_NOGRANT_KEY=$KEY_NOGRANT"
  echo "BPM_E2E_SCOPED_KEY=$KEY_SCOPED"
  echo "BPM_E2E_WRITER_KEY=$KEY_WRITER"
} > "$WORK/secret/keys.env"
unset KEY_OPERATOR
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

# Only the bridge port is published (on host loopback). Qdrant and the stub listen on the
# shared namespace's loopback only, so no other container on Docker's bridge reaches them.
start QDRANT qdrant -p 127.0.0.1::5681 -e QDRANT__SERVICE__HOST=127.0.0.1 "$QDRANT_IMAGE"
NS="container:$QDRANT"
start EMBED embed --network "$NS" \
  -v "$PWD/scripts/e2e/embed_stub.py:/stub/embed_stub.py:ro" "$STUB_IMAGE" python3 /stub/embed_stub.py

up=0
for _ in $(seq 1 60); do
  if docker exec "$EMBED" python3 -c \
    "import urllib.request as u; u.urlopen('http://127.0.0.1:6333/readyz', timeout=1); u.urlopen('http://127.0.0.1:11434/api/tags', timeout=1)" \
    >/dev/null 2>&1; then up=1; break; fi
  sleep 1
done
[ "$up" = 1 ] || fail "Qdrant or the embedding stub did not come up"

docker run --rm --cidfile "$WORK/cid/init" --name="$PREFIX-init-$RUN" --label "$LABEL" --network "$NS" \
  -e QDRANT_URL="http://127.0.0.1:6333" --entrypoint node "$MEMORY_IMAGE" dist/store-init.js qdrant >/dev/null \
  || fail "store init failed"

start MEMORY memory --network "$NS" --env-file "$WORK/secret/keys.env" \
  -e QDRANT_URL="http://127.0.0.1:6333" -e OLLAMA_URL="http://127.0.0.1:11434" \
  -e GOVERNANCE_HTTP_PORT=5681 -e GOVERNANCE_BIND_ADDR=0.0.0.0 -e RERANK_ENABLED=false \
  -e BPM_ACCESS_POLICY=/policy/access-policy.json -v "$WORK/policy:/policy:ro" "$MEMORY_IMAGE"
rm -f "$WORK/secret/keys.env"  # read once, at create
PORT="$(docker port "$QDRANT" 5681/tcp | sed -n '1s/.*://p')"
[ -n "$PORT" ] || fail "the bridge port was not published"

# Only now are the four keys the tests use exported, to the readiness probe and pytest.
export AGENTXDR_MEMORY_E2E_URL="http://127.0.0.1:$PORT"
export AGENTXDR_MEMORY_E2E_KEY="$KEY_AGENTXDR"
export AGENTXDR_MEMORY_E2E_NOGRANT_KEY="$KEY_NOGRANT"
export AGENTXDR_MEMORY_E2E_SCOPED_KEY="$KEY_SCOPED"
export AGENTXDR_MEMORY_E2E_WRITER_KEY="$KEY_WRITER"
unset KEY_AGENTXDR KEY_NOGRANT KEY_SCOPED KEY_WRITER

# The bridge is up when AgentXDR's principal can list rollbacks. The key is read from
# the environment, never put on a command line.
"$PYTHON" - <<'PY' || fail "the memory bridge did not come up"
import json, os, sys, time, urllib.error, urllib.request
req = urllib.request.Request(os.environ["AGENTXDR_MEMORY_E2E_URL"] + "/memory/rollback", method="POST",
                             data=json.dumps({"operation": "list"}).encode(),
                             headers={"Content-Type": "application/json",
                                      "x-api-key": os.environ["AGENTXDR_MEMORY_E2E_KEY"]})
class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):  # never follow: the key stays on this request
        return None
opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect)  # loopback: no proxy
for _ in range(90):
    try:
        with opener.open(req, timeout=2) as r:
            if r.status == 200:
                raise SystemExit(0)
    except SystemExit:
        raise
    except urllib.error.HTTPError as e:
        if e.code in (401, 403):  # up, but it refuses the key: a policy problem, not a slow start
            print(f"the memory bridge answered {e.code} to the agentxdr principal", file=sys.stderr)
            raise SystemExit(1)
    except Exception:
        pass
    time.sleep(1)
raise SystemExit(1)
PY

AGENTXDR_MEMORY_E2E_REQUIRED=1 "$PYTHON" -m pytest -q tests/test_memory_rollback_e2e.py "$@"
