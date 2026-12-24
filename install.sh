#!/bin/sh
# AgentXDR one-command install:
#
#   sh install.sh                      install (or upgrade in place), start, wait for health
#   sh install.sh --tokens-out FILE    when new tokens are created: write them to FILE
#                                      (mode 0600) instead of printing them
#
# Writes compose.yaml into $AGENTXDR_HOME (default ~/agentxdr), verifies the image's
# signature when cosign is installed, pulls the image, initializes the node once
# (the first collector and operator tokens are printed ONCE, here, or written to the
# --tokens-out file), starts it and waits until GET /health answers. Re-running it
# upgrades in place and keeps the data volume. Needs Docker with the compose plugin.
set -eu

VERSION=0.5.1
IMAGE=ghcr.io/bulletproofsoftwareai/bulletproof-agentxdr:$VERSION
IDENTITY='^https://github.com/BulletproofSoftwareAI/bulletproof-agentxdr/\.github/workflows/release\.yml@refs/tags/v'
ISSUER=https://token.actions.githubusercontent.com
HOME_DIR=${AGENTXDR_HOME:-$HOME/agentxdr}
PORT=${AGENTXDR_PORT:-8701}

die() { printf 'install.sh: %s\n' "$*" >&2; exit 1; }

usage() {
  cat <<'USAGE'
Usage: sh install.sh [--tokens-out FILE]

  --tokens-out FILE  when the node's tokens are created, write them to FILE (0600)
                     instead of printing them; FILE must not exist yet

Environment: AGENTXDR_HOME (~/agentxdr), AGENTXDR_PORT (8701),
             AGENTXDR_SKIP_VERIFY=1 (do not check the image signature).
USAGE
}

TOKENS_OUT=
while [ $# -gt 0 ]; do
  case $1 in
    --tokens-out)
      [ $# -ge 2 ] && [ -n "$2" ] || die "--tokens-out needs a file name"
      TOKENS_OUT=$2
      shift
      ;;
    --tokens-out=*)
      TOKENS_OUT=${1#*=}
      [ -n "$TOKENS_OUT" ] || die "--tokens-out needs a file name"
      ;;
    -h | --help)
      usage
      exit 0
      ;;
    *) die "unknown option: $1 (see --help)" ;;
  esac
  shift
done
case $TOKENS_OUT in
  '' | /*) ;;
  *) TOKENS_OUT=$(pwd)/$TOKENS_OUT ;;
esac

command -v docker >/dev/null 2>&1 || die "docker is not installed"
docker compose version >/dev/null 2>&1 || die "the docker compose plugin is not installed"
# compose.yaml loads its settings file with `env_file: required: false`, which Compose
# reads from 2.24 on; an older one would refuse the file with a parse error.
CV=$(docker compose version --short 2>/dev/null | sed 's/^v//')
CMAJ=${CV%%.*}; CMIN=${CV#*.}; CMIN=${CMIN%%.*}
case "$CMAJ$CMIN" in *[!0-9]*|'') die "cannot read the docker compose version ($CV)";; esac
[ "$CMAJ" -gt 2 ] || { [ "$CMAJ" -eq 2 ] && [ "$CMIN" -ge 24 ]; } \
  || die "docker compose $CV is too old: 2.24 or later is needed"

if ! { mkdir -p "$HOME_DIR" && cd "$HOME_DIR"; }; then
  die "cannot make or open the folder $HOME_DIR; set AGENTXDR_HOME to a folder you can write to. Nothing was changed."
fi
if [ -e compose.yaml ]; then W=compose.yaml; else W=.; fi
if [ ! -r "$W" ] || [ ! -w "$W" ]; then
  die "cannot write compose.yaml in $HOME_DIR; make it writable for you, or set AGENTXDR_HOME to another folder. Nothing was changed."
fi
# Until the new image has accepted the settings, every exit puts the old compose file back (its
# content only: a link stays a link).
OLD=
if [ -f compose.yaml ]; then OLD=$(mktemp); cat compose.yaml > "$OLD"; fi
put_back() { if [ -n "$OLD" ]; then cat "$OLD" > compose.yaml; rm -f "$OLD"; else rm -f compose.yaml; fi; }
trap put_back EXIT
trap 'exit 130' HUP INT TERM
cat > compose.yaml <<'COMPOSE'
# AgentXDR, standalone. `sh install.sh` writes this file and runs it; or by hand:
#   docker compose run --rm agentxdr init node   # once: keys, ledger, first tokens (printed once)
#   docker compose up -d                        # console: http://127.0.0.1:8701/console
# Optional settings go in a .env file beside this one (see docs/OPERATIONS.md):
#   AGENTXDR_JUDGE_URL, AGENTXDR_BROKER_URL / _TOKEN / _CONTAIN_TOKEN, AGENTXDR_ROUTER_URL / _TOKEN, ...
# AgentXDR runs alone: with none of them set it ingests over its own API only.
name: agentxdr
services:
  agentxdr:
    image: ghcr.io/bulletproofsoftwareai/bulletproof-agentxdr:${AGENTXDR_VERSION:-0.5.1}
    restart: unless-stopped
    ports:
      - "127.0.0.1:${AGENTXDR_PORT:-8701}:8701"
    volumes:
      - agentxdr-data:/data
    # Every setting in the .env file beside this one reaches the container as written
    # (AGENTXDR_MODE, the pre-0.4.0 AGENTDR_ names, ...). A service env_file added by an
    # override still applies; the entries below win over both. Needs Compose 2.24+.
    env_file:
      - path: .env
        required: false
    environment:
      # The stock image has no Memgraph driver: a URI from .env would stop it at startup.
      # To use Memgraph, build with the memgraph extra and override this in compose.override.yaml.
      AGENTXDR_MEMGRAPH_URI: ""
      AGENTDR_MEMGRAPH_URI: ""
      # The mode in front of the compose command (AGENTXDR_MODE=shadow docker compose up). Not
      # named AGENTXDR_MODE here: that entry would hide the mode of an env_file, even when empty.
      AGENTXDR_COMPOSE_MODE: ${AGENTXDR_MODE:-}
      AGENTXDR_COMPOSE_OLD_MODE: ${AGENTDR_MODE:-}
      AGENTXDR_JUDGE_URL: ${AGENTXDR_JUDGE_URL:-}
      # Empty = the app's own default. A default written here would hide the pre-0.4.0 name in .env.
      AGENTXDR_JUDGE_MODEL: ${AGENTXDR_JUDGE_MODEL:-}
      AGENTXDR_BROKER_URL: ${AGENTXDR_BROKER_URL:-}
      AGENTXDR_BROKER_TOKEN: ${AGENTXDR_BROKER_TOKEN:-}
      AGENTXDR_BROKER_CONTAIN_TOKEN: ${AGENTXDR_BROKER_CONTAIN_TOKEN:-}
      AGENTXDR_ROUTER_URL: ${AGENTXDR_ROUTER_URL:-}
      AGENTXDR_ROUTER_TOKEN: ${AGENTXDR_ROUTER_TOKEN:-}
      AGENTXDR_ALERT_THRESHOLD: ${AGENTXDR_ALERT_THRESHOLD:-}
      AGENTXDR_ALERT_WEBHOOK: ${AGENTXDR_ALERT_WEBHOOK:-}
      AGENTXDR_ALERT_WEBHOOK_TOKEN: ${AGENTXDR_ALERT_WEBHOOK_TOKEN:-}
    read_only: true
    tmpfs:
      - /tmp
    cap_drop: [ALL]
    security_opt:
      - no-new-privileges:true
volumes:
  agentxdr-data:
COMPOSE
export AGENTXDR_VERSION="$VERSION" AGENTXDR_PORT="$PORT"

if [ "${AGENTXDR_SKIP_VERIFY:-}" = 1 ]; then
  printf 'AGENTXDR_SKIP_VERIFY=1: not checking the image signature.\n'
elif command -v cosign >/dev/null 2>&1; then
  printf 'Verifying the image signature with cosign...\n'
  cosign verify --certificate-identity-regexp "$IDENTITY" --certificate-oidc-issuer "$ISSUER" "$IMAGE" >/dev/null \
    || die "signature check failed for $IMAGE; not installing"
  printf 'Signature OK: built by the bulletproof-agentxdr release workflow.\n'
else
  printf 'cosign not found: skipping the signature check. To check it yourself:\n'
  printf "  cosign verify --certificate-identity-regexp '%s' --certificate-oidc-issuer %s %s\n" "$IDENTITY" "$ISSUER" "$IMAGE"
fi

[ "${AGENTXDR_NO_PULL:-}" = 1 ] || docker compose pull --quiet
# BEGIN path-check
# The node key, tokens and ledger must live on the agentxdr-data volume (/data); anywhere
# else they vanish when the container is replaced. Ask the image just pinned and checked
# where the app will put them, resolving the settings as the app does (current name, then
# old name; an empty data dir means the app's relative default) and following symlinks and
# relative paths inside the container, and refuse anything that does not land under /data.
# The raw values are checked for a line break inside the probe (exit 3), before any command
# substitution could strip a trailing one: the app would use the path with it.
# real() resolves the longest part of a path that exists and appends the rest as written; a link
# to a folder that is not there yet is followed too.
# shellcheck disable=SC2016 # expanded by the probe's own shell, in the container
NODE_PATHS='real() {
  p=$1; rest=; i=0
  while :; do
    while [ "$p" != / ] && [ "$p" != "${p%/}" ]; do p=${p%/}; done
    [ ! -e "$p" ] || break
    i=$((i + 1)); [ "$i" -le 200 ] || { printf "a loop of links at %s" "$1"; return; }
    if [ -L "$p" ]; then
      l=$(readlink -- "$p")
      case $l in /*) p=$l ;; *) p=$(dirname -- "$p")/$l ;; esac
    else
      rest=/$(basename -- "$p")$rest; p=$(dirname -- "$p")
    fi
  done
  p=$(readlink -f -- "$p"); p=${p%/}$rest; printf %s "${p:-/}"
}
d=${AGENTXDR_DATA_DIR:-${AGENTDR_DATA_DIR:-}}; t=${AGENTXDR_TOKENS_FILE:-${AGENTDR_TOKENS_FILE:-${d:-.agentxdr}/tokens.yaml}}
n=$(printf "\n."); case "$d$t" in *"${n%.}"*) exit 3 ;; esac
[ -z "$d" ] || d=$(real "$d"); t=$(real "$t"); printf "%s\n%s\n" "$d" "$t"'
rc=0
CUR=$(docker compose run --rm --no-deps -T --entrypoint sh agentxdr -c "$NODE_PATHS") || rc=$?
[ "$rc" != 3 ] \
  || die "AGENTXDR_DATA_DIR or AGENTXDR_TOKENS_FILE spans more than one line or ends in a line break; set each to a single path under /data"
[ "$rc" = 0 ] || die "cannot read the node's settings with docker compose; not installing"
[ "$(printf '%s\n' "$CUR" | wc -l | tr -d ' ')" = 2 ] \
  || die "AGENTXDR_DATA_DIR or AGENTXDR_TOKENS_FILE spans more than one line; set each to a single path under /data"
D=$(printf '%s\n' "$CUR" | sed -n 1p); T=$(printf '%s\n' "$CUR" | sed -n 2p)
on_volume() { case "$1" in */..|*/../*) return 1 ;; /data|/data/*) return 0 ;; *) return 1 ;; esac; }
[ -n "$D" ] || die "AGENTXDR_DATA_DIR is set empty, which means the app's relative default (.agentxdr in the container's working folder), which is not on the agentxdr-data volume at /data; the node's files would be lost when the container is replaced. If a node already runs with that default, copy its files onto the volume while its container still exists: cd $HOME_DIR && docker compose exec agentxdr sh -c 'cp -a .agentxdr/. /data/' (.agentdr for a node made before 0.4.0). Then remove AGENTXDR_DATA_DIR from .env and run install.sh again."
on_volume "$D" || die "AGENTXDR_DATA_DIR resolves to '$D', which is not on the agentxdr-data volume at /data; the node's files would be lost when the container is replaced. Set it under /data (or remove it) and run install.sh again."
on_volume "$T" || die "AGENTXDR_TOKENS_FILE resolves to '$T', which is not on the agentxdr-data volume at /data. Set it under /data (or remove it) and run install.sh again."
# END path-check
# Ask the new image whether the node would start with these settings, before the running one
# is replaced. A check that cannot run stops nothing. The mode lines of .env go along (no other
# line): Compose hides them from the node when an override and the shell both name a mode. As in
# Compose, a quoted value may run over several lines, and a line inside it is not a setting.
# shellcheck disable=SC2016 # awk's own $0
MODE_LINES='{
  s = $0
  while (1) {
    if (q == "") {
      if (s ~ /^[ \t]*#/ || !match(s, /^[^=:]*[=:][ \t]*/)) next
      if (s ~ /^[ \t]*(export[ \t]+)?AGENT(XDR|DR)_MODE[ \t]*=/) print s
      s = substr(s, RLENGTH + 1); q = substr(s, 1, 1)
      if (q != "\"" && q != "\047") { q = ""; next }
      s = substr(s, 2)
    }
    for (i = 1; i <= length(s) && substr(s, i, 1) != q; i++) if (substr(s, i, 1) == "\\") i++
    if (i > length(s)) next
    s = substr(s, i + 1); q = ""
  }
}'
FILE_MODES=$(awk "$MODE_LINES" .env 2>/dev/null) || FILE_MODES=
rc=0
WHY=$(docker compose run --rm --no-deps -T --entrypoint python agentxdr -c '
import sys
from agentxdr.config import WHERE_TO_CHANGE, Config, SettingError
from agentxdr.server import check_settings
try:
    config = Config.from_env()
    config.check_state_paths()
    check_settings(config)
    modes = (line.split("=", 1) for line in sys.argv[1].splitlines())
    for name, value in {name.split()[-1]: value for name, value in modes}.items():
        value = value.split(" #")[0].strip(" \t\r\"\x27").lower()
        if value in ("shadow", "enforce") and value != config.mode:
            raise SettingError(f"two different modes: {name} is {value} (in .env), and the node would run in {config.mode}, "
                               "as compose.override.yaml and your shell say. Name the mode in only one of these places")
except ValueError as exc:  # a refused setting, or a state file that would not be on the volume
    print(f"error: {str(exc).rstrip(chr(46))}. {WHERE_TO_CHANGE}")
    sys.exit(3)
' "$FILE_MODES" 2>/dev/null) || rc=$?
if [ "$rc" = 3 ]; then
  printf '%s\n' "$WHY" >&2
  die "not installed, nothing was changed; a node that was running still runs. Run install.sh again when the setting is right."
fi
[ "$rc" = 0 ] || printf 'install.sh: could not check the settings before the update; going on without that check.\n' >&2
trap - EXIT HUP INT TERM
[ -z "$OLD" ] || rm -f "$OLD"
# init_node TERMINAL_NOTE FILE_NOTE: run `agentxdr init node`, whose output carries the new
# tokens. Without --tokens-out it is printed here, once. With it, it goes to that file,
# created 0600 and never over an existing file or link, and only the file's name is printed.
init_node() {
  if [ -z "$TOKENS_OUT" ]; then
    printf '%s\n' "$1"
    docker compose run --rm --no-deps agentxdr init node
    return
  fi
  printf '%s\n' "$2"
  if [ -e "$TOKENS_OUT" ] || [ -L "$TOKENS_OUT" ]; then
    die "$TOKENS_OUT already exists; no tokens were created. Re-run with another --tokens-out path."
  fi
  if ! (umask 077 && set -C && docker compose run --rm --no-deps -T agentxdr init node > "$TOKENS_OUT"); then
    [ ! -s "$TOKENS_OUT" ] || die "agentxdr init node failed (see the error above); what it printed, tokens included, is in $TOKENS_OUT"
    die "could not write $TOKENS_OUT or run agentxdr init node (see the error above)"
  fi
  [ -s "$TOKENS_OUT" ] || die "$TOKENS_OUT is empty: agentxdr init node printed no tokens"
  printf 'First-run tokens written to %s (mode 0600): store them in your vault, then delete the file.\n' "$TOKENS_OUT"
}
if docker compose run --rm --no-deps --entrypoint sh agentxdr -c 'test -f "$1/node.key"' sh "$D"; then
  if docker compose run --rm --no-deps --entrypoint sh agentxdr -c 'test -f "$1"' sh "$T"; then
    printf 'Existing node found: keeping its keys, tokens and ledger.\n'
  else
    printf '\nExisting node found, but no tokens file at %s. Keeping the node key and creating\n' "$T"
    init_node 'new tokens; they are shown ONCE, store them now.' 'new tokens.'
    NEW_TOKENS=1
  fi
# Empty means find listed /data without an error and printed no marker for any entry: a name
# made only of line breaks still prints the marker.
elif ! docker compose run --rm --no-deps --entrypoint sh agentxdr -c 'L=$(find /data -mindepth 1 -maxdepth 1 -exec printf x \; -quit) && [ -z "$L" ]'; then
  die "the agentxdr-data volume holds files (or cannot be listed) but there is no node key at $D/node.key. Not starting a new identity over them: point AGENTXDR_DATA_DIR at the old node's folder under /data, or remove the volume yourself if its files are not needed."
else
  printf '\n'
  init_node 'First start. These tokens are shown ONCE; store them now.' 'First start.'
fi
if [ "${NEW_TOKENS:-}" = 1 ]; then docker compose up -d --force-recreate; else docker compose up -d; fi

i=0
until curl -fsS "http://127.0.0.1:$PORT/health" >/dev/null 2>&1; do
  i=$((i + 1))
  [ "$i" -lt 60 ] || die "AgentXDR did not answer on port $PORT within 60 s; see: docker compose -f $HOME_DIR/compose.yaml logs"
  sleep 1
done
printf '\nAgentXDR %s is running.\n' "$VERSION"
printf '  Console: http://127.0.0.1:%s/console (sign in with the operator token)\n' "$PORT"
printf '  Health:  curl -s http://127.0.0.1:%s/health\n' "$PORT"
printf '  Files:   %s (optional settings go in a .env file there)\n' "$HOME_DIR"
