#!/usr/bin/env bash
# Run the test suite with AgentXDR alone: no broker, event-router, memory stack,
# Memgraph or judge (the CI job `zero-siblings`). The suite runs in a new network
# namespace that has only loopback, as the calling user, with AGENTXDR_ZERO_SIBLINGS=1,
# so tests/conftest.py refuses to start if any sibling could be reached and fails the
# run unless every test that needs one was skipped with a reason.
#
#   bash scripts/zero-siblings.sh -q -rs      # arguments go to pytest
#
# Linux only. Needs util-linux `unshare`, iproute2 `ip`, and root or sudo (a network
# namespace needs CAP_SYS_ADMIN). PYTHON picks the interpreter that has agentxdr
# installed (default: `python` on PATH).
set -euo pipefail
cd "$(dirname "$0")/.."

python=$(command -v "${PYTHON:-python}") || { echo "zero-siblings: no ${PYTHON:-python} on PATH" >&2; exit 2; }
export AGENTXDR_ZERO_SIBLINGS=1

if [ "$(id -u)" -eq 0 ]; then
  exec unshare --net -- sh -ec 'ip link set lo up; exec "$@"' sh "$python" -m pytest "$@"
fi

# As root only to make the namespace and bring loopback up; the suite runs as this user,
# with this environment (a sibling setting left in it is what the conftest must catch).
export ZS_USER ZS_PATH
ZS_USER=$(id -un)
ZS_PATH=$PATH
exec sudo --preserve-env unshare --net -- \
  sh -ec 'ip link set lo up; exec sudo --preserve-env -u "$ZS_USER" env PATH="$ZS_PATH" "$@"' \
  sh "$python" -m pytest "$@"
