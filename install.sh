#!/bin/sh
# AgentXDR one-command install: sh install.sh
#
# Writes compose.yaml into $AGENTXDR_HOME (default ~/agentxdr), verifies the image's
# signature when cosign is installed, pulls the image, initializes the node once
# (the first collector and operator tokens are printed ONCE, here), starts it and
# waits until GET /health answers. Re-running it upgrades in place and keeps the
# data volume. Needs Docker with the compose plugin.
set -eu

VERSION=0.4.7
IMAGE=ghcr.io/bulletproofsoftwareai/bulletproof-agentxdr:$VERSION
IDENTITY='^https://github.com/BulletproofSoftwareAI/bulletproof-agentxdr/\.github/workflows/release\.yml@refs/tags/v'
ISSUER=https://token.actions.githubusercontent.com
HOME_DIR=${AGENTXDR_HOME:-$HOME/agentxdr}
PORT=${AGENTXDR_PORT:-8701}

die() { printf 'install.sh: %s\n' "$*" >&2; exit 1; }
command -v docker >/dev/null 2>&1 || die "docker is not installed"
docker compose version >/dev/null 2>&1 || die "the docker compose plugin is not installed"
# compose.yaml loads its settings file with `env_file: required: false`, which Compose
# reads from 2.24 on; an older one would refuse the file with a parse error.
CV=$(docker compose version --short 2>/dev/null | sed 's/^v//')
CMAJ=${CV%%.*}; CMIN=${CV#*.}; CMIN=${CMIN%%.*}
case "$CMAJ$CMIN" in *[!0-9]*|'') die "cannot read the docker compose version ($CV)";; esac
[ "$CMAJ" -gt 2 ] || { [ "$CMAJ" -eq 2 ] && [ "$CMIN" -ge 24 ]; } \
  || die "docker compose $CV is too old: 2.24 or later is needed"

mkdir -p "$HOME_DIR"
cd "$HOME_DIR"
# BEGIN path-check
# compose.yaml fixes the node's data at /data and its tokens at /data/tokens.yaml. An
# existing install whose settings (its .env, an override file, an env_file) put them
# elsewhere would, after this upgrade, start a new identity and ledger and leave the old
# ones unused, so stop instead. The current container is asked, so Compose's own parsing,
# override files and the current-name-before-old-name fallback all apply.
NODE_PATHS='d=${AGENTXDR_DATA_DIR:-${AGENTDR_DATA_DIR:-/data}}; printf "%s\n%s\n" "$d" "${AGENTXDR_TOKENS_FILE:-${AGENTDR_TOKENS_FILE:-$d/tokens.yaml}}"'
if [ -f compose.yaml ]; then
  CUR=$(docker compose run --rm --no-deps -T --entrypoint sh agentxdr -c "$NODE_PATHS") \
    || die "cannot read the current node's settings with docker compose in $HOME_DIR; not upgrading"
  CUR_DATA=$(printf '%s\n' "$CUR" | sed -n 1p)
  CUR_TOKENS=$(printf '%s\n' "$CUR" | sed -n 2p)
  { [ "$CUR_DATA" = /data ] && [ "$CUR_TOKENS" = /data/tokens.yaml ]; } \
    || die "the current node keeps its data at $CUR_DATA and its tokens at $CUR_TOKENS, but from 0.4.7 they always live at /data and /data/tokens.yaml. Move the keys, tokens and ledger there (inside the agentxdr-data volume), remove the setting that moves them, and run install.sh again."
fi
# END path-check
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
    image: ghcr.io/bulletproofsoftwareai/bulletproof-agentxdr:${AGENTXDR_VERSION:-0.4.7}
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
      # Fixed: the node key and tokens stay on the /data volume, and the stock image has
      # no Memgraph driver. These win over the env_file, so the settings file can't move them.
      AGENTXDR_DATA_DIR: /data
      AGENTXDR_TOKENS_FILE: /data/tokens.yaml
      AGENTXDR_MEMGRAPH_URI: ""
      AGENTDR_MEMGRAPH_URI: ""
      AGENTXDR_JUDGE_URL: ${AGENTXDR_JUDGE_URL:-}
      AGENTXDR_JUDGE_MODEL: ${AGENTXDR_JUDGE_MODEL:-llama3.2}
      AGENTXDR_BROKER_URL: ${AGENTXDR_BROKER_URL:-}
      AGENTXDR_BROKER_TOKEN: ${AGENTXDR_BROKER_TOKEN:-}
      AGENTXDR_BROKER_CONTAIN_TOKEN: ${AGENTXDR_BROKER_CONTAIN_TOKEN:-}
      AGENTXDR_ROUTER_URL: ${AGENTXDR_ROUTER_URL:-}
      AGENTXDR_ROUTER_TOKEN: ${AGENTXDR_ROUTER_TOKEN:-}
      AGENTXDR_ALERT_THRESHOLD: ${AGENTXDR_ALERT_THRESHOLD:-high}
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
if docker compose run --rm --no-deps --entrypoint sh agentxdr -c 'test -f /data/node.key'; then
  printf 'Existing node found: keeping its keys, tokens and ledger.\n'
else
  printf '\nFirst start. These tokens are shown ONCE; store them now.\n'
  docker compose run --rm --no-deps agentxdr init node
fi
docker compose up -d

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
