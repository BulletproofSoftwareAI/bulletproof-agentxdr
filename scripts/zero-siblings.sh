#!/usr/bin/env bash
# Run the test suite with AgentXDR alone: no broker, event-router, memory stack,
# Memgraph or judge (the CI job `zero-siblings`). The suite runs in a new network
# namespace that has only loopback, as the calling user, with AGENTXDR_ZERO_SIBLINGS=1,
# so tests/conftest.py refuses to start if any sibling could be reached and fails the
# run unless every test that needs one was skipped with a reason.
#
#   bash scripts/zero-siblings.sh -q -rs      # arguments go to pytest
#
# Linux only. Needs util-linux `unshare` and `setpriv`, iproute2 `ip`, and root or sudo
# (a network namespace needs CAP_SYS_ADMIN). PYTHON picks the interpreter that has
# agentxdr installed (default: `python` on PATH).
set -euo pipefail

python=$(command -v "${PYTHON:-python}") || { echo "zero-siblings: no ${PYTHON:-python} on PATH" >&2; exit 2; }
# The interpreter itself, not a shim: the launcher below starts with sudo's environment.
python=$("$python" -c 'import sys; print(sys.executable)')
cd "$(dirname "$0")/.."
export AGENTXDR_ZERO_SIBLINGS=1

if [ "$(id -u)" -eq 0 ]; then
  exec unshare --net -- sh -ec 'ip link set lo up; exec "$@"' sh "$python" -m pytest "$@"
fi

command -v sudo >/dev/null || { echo "zero-siblings: needs root or sudo (for unshare --net)" >&2; exit 2; }

# sudo resets the environment, and may not preserve it on request. The suite must run
# with this one (a sibling setting left in it is what the conftest has to catch), so
# it goes through a pipe: root makes the namespace and brings loopback up, setpriv
# drops back to this user, and a small launcher reads the environment from stdin,
# points stdin at /dev/null, and starts pytest with exactly that environment.
launch='
import os, sys
data = sys.stdin.buffer.read()
env = dict(os.fsdecode(i).split("=", 1) for i in data.split(b"\0") if b"=" in i)
null = os.open(os.devnull, os.O_RDONLY)
os.dup2(null, 0)
os.close(null)
os.execve(sys.executable, [sys.executable, "-m", "pytest", *sys.argv[1:]], env)
'
# The launcher itself starts under sudo's reset environment; an interpreter built with
# a shared libpython (actions/setup-python's) needs LD_LIBRARY_PATH to start at all.
pre=()
if [ -n "${LD_LIBRARY_PATH:-}" ]; then pre=(env "LD_LIBRARY_PATH=$LD_LIBRARY_PATH"); fi
env -0 | sudo unshare --net -- sh -ec '
  ip link set lo up
  uid=$1 gid=$2
  shift 2
  exec setpriv --reuid="$uid" --regid="$gid" --init-groups -- "$@"
' sh "$(id -u)" "$(id -g)" ${pre[@]+"${pre[@]}"} "$python" -I -c "$launch" "$@"
