#!/usr/bin/env bash
# Run the test suite with AgentXDR alone: no broker, event-router, memory stack,
# Memgraph or judge (the CI job `zero-siblings`). The suite runs in a new network
# namespace that has only loopback, with AGENTXDR_ZERO_SIBLINGS=1 and the caller's
# environment, as the calling user (run by root, it stays root), so tests/conftest.py
# refuses to start if any sibling could be reached and fails the run unless every test
# that needs one was skipped with a reason. Exit status is pytest's, except: 70 when
# pytest passes without the conftest's summary line (the check did not run), and 69
# when there is no python, or neither root nor passwordless sudo (codes pytest does not
# use). A failure of unshare or ip itself is reported with its own status.
#
#   bash scripts/zero-siblings.sh -q -rs      # arguments go to pytest
#
# Linux only. Needs util-linux `unshare` and `setpriv`, iproute2 `ip`, and root or
# passwordless sudo (a network namespace needs CAP_SYS_ADMIN). PYTHON picks the
# interpreter that has agentxdr installed (default: `python` on PATH).
set -euo pipefail

python=$(command -v "${PYTHON:-python}") || { echo "zero-siblings: no ${PYTHON:-python} on PATH" >&2; exit 69; }
# The interpreter itself, not a shim: the launcher below starts with sudo's environment.
python=$("$python" -c 'import sys; print(sys.executable)')
cd "$(dirname "$0")/.."
export AGENTXDR_ZERO_SIBLINGS=1

SUMMARY="zero-siblings: no sibling setting, package, interface, route or port; whole suite"
log=$(mktemp)
trap 'rm -f "$log"' EXIT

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

run_as_root() {
  unshare --net -- sh -ec 'ip link set lo up; exec "$@"' sh "$python" -m pytest "$@"
}

run_with_sudo() {
  command -v sudo >/dev/null || { echo "zero-siblings: needs root or sudo (for unshare --net)" >&2; return 69; }
  sudo -n true 2>/dev/null || { echo "zero-siblings: sudo needs a password here; run as root or with passwordless sudo" >&2; return 69; }
  # The launcher starts under sudo's reset environment; an interpreter built with a
  # shared libpython (actions/setup-python's) needs LD_LIBRARY_PATH to start at all.
  local pre=()
  if [ -n "${LD_LIBRARY_PATH:-}" ]; then pre=(env "LD_LIBRARY_PATH=$LD_LIBRARY_PATH"); fi
  env -0 | sudo -n unshare --net -- sh -ec '
    ip link set lo up
    uid=$1 gid=$2
    shift 2
    exec setpriv --reuid="$uid" --regid="$gid" --init-groups -- "$@"
  ' sh "$(id -u)" "$(id -g)" ${pre[@]+"${pre[@]}"} "$python" -I -c "$launch" "$@"
}

set +e
if [ "$(id -u)" -eq 0 ]; then
  run_as_root "$@" 2>&1 | tee "$log"
else
  run_with_sudo "$@" 2>&1 | tee "$log"
fi
rc=$?
set -e

if [ "$rc" -eq 0 ] && ! grep -qxF "$SUMMARY" "$log"; then
  echo "zero-siblings: pytest passed, but the zero-siblings check did not report (was tests/conftest.py loaded?)" >&2
  rc=70
fi
exit "$rc"
