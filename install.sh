#!/bin/sh
# AgentXDR one-command install: sh install.sh
#
# Writes compose.yaml into $AGENTXDR_HOME (default ~/agentxdr), verifies the image's
# signature when cosign is installed, pulls the image, initializes the node once
# (the first collector and operator tokens are printed ONCE, here), starts it and
# waits until GET /health answers. Re-running it upgrades in place and keeps the
# data volume. Needs Docker with the compose plugin.
set -eu

VERSION=0.4.5
IMAGE=ghcr.io/bulletproofsoftwareai/bulletproof-agentxdr:$VERSION
IDENTITY='^https://github.com/BulletproofSoftwareAI/bulletproof-agentxdr/\.github/workflows/release\.yml@refs/tags/v'
ISSUER=https://token.actions.githubusercontent.com
HOME_DIR=${AGENTXDR_HOME:-$HOME/agentxdr}
PORT=${AGENTXDR_PORT:-8701}

die() { printf 'install.sh: %s\n' "$*" >&2; exit 1; }
command -v docker >/dev/null 2>&1 || die "docker is not installed"
docker compose version >/dev/null 2>&1 || die "the docker compose plugin is not installed"

mkdir -p "$HOME_DIR"
cd "$HOME_DIR"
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
    image: ghcr.io/bulletproofsoftwareai/bulletproof-agentxdr:${AGENTXDR_VERSION:-0.4.5}
    restart: unless-stopped
    ports:
      - "127.0.0.1:${AGENTXDR_PORT:-8701}:8701"
    volumes:
      - agentxdr-data:/data
    environment:
      AGENTXDR_MODE: ${AGENTXDR_MODE:-${AGENTDR_MODE:-}}
      AGENTXDR_JUDGE_URL: ${AGENTXDR_JUDGE_URL:-${AGENTDR_JUDGE_URL:-}}
      AGENTXDR_JUDGE_MODEL: ${AGENTXDR_JUDGE_MODEL:-${AGENTDR_JUDGE_MODEL:-llama3.2}}
      AGENTXDR_JUDGE_TIMEOUT_S: ${AGENTXDR_JUDGE_TIMEOUT_S:-${AGENTDR_JUDGE_TIMEOUT_S:-20}}
      AGENTXDR_FEED_INTERVAL_S: ${AGENTXDR_FEED_INTERVAL_S:-${AGENTDR_FEED_INTERVAL_S:-5}}
      AGENTXDR_BROKER_URL: ${AGENTXDR_BROKER_URL:-${AGENTDR_BROKER_URL:-}}
      AGENTXDR_BROKER_TOKEN: ${AGENTXDR_BROKER_TOKEN:-${AGENTDR_BROKER_TOKEN:-}}
      AGENTXDR_BROKER_CONTAIN_TOKEN: ${AGENTXDR_BROKER_CONTAIN_TOKEN:-${AGENTDR_BROKER_CONTAIN_TOKEN:-}}
      AGENTXDR_MEMORY_URL: ${AGENTXDR_MEMORY_URL:-${AGENTDR_MEMORY_URL:-}}
      AGENTXDR_MEMORY_KEY: ${AGENTXDR_MEMORY_KEY:-${AGENTDR_MEMORY_KEY:-}}
      AGENTXDR_MEMORY_ROLLBACK: ${AGENTXDR_MEMORY_ROLLBACK:-${AGENTDR_MEMORY_ROLLBACK:-}}
      AGENTXDR_ROUTER_URL: ${AGENTXDR_ROUTER_URL:-${AGENTDR_ROUTER_URL:-}}
      AGENTXDR_ROUTER_TOKEN: ${AGENTXDR_ROUTER_TOKEN:-${AGENTDR_ROUTER_TOKEN:-}}
      AGENTXDR_ALERT_THRESHOLD: ${AGENTXDR_ALERT_THRESHOLD:-${AGENTDR_ALERT_THRESHOLD:-high}}
      AGENTXDR_ALERT_WEBHOOK: ${AGENTXDR_ALERT_WEBHOOK:-${AGENTDR_ALERT_WEBHOOK:-}}
      AGENTXDR_ALERT_WEBHOOK_TOKEN: ${AGENTXDR_ALERT_WEBHOOK_TOKEN:-${AGENTDR_ALERT_WEBHOOK_TOKEN:-}}
      AGENTXDR_SIEM_OTLP_URL: ${AGENTXDR_SIEM_OTLP_URL:-${AGENTDR_SIEM_OTLP_URL:-}}
      AGENTXDR_SIEM_OTLP_HEADERS: ${AGENTXDR_SIEM_OTLP_HEADERS:-${AGENTDR_SIEM_OTLP_HEADERS:-}}
      AGENTXDR_SIEM_SYSLOG_URL: ${AGENTXDR_SIEM_SYSLOG_URL:-${AGENTDR_SIEM_SYSLOG_URL:-}}
      AGENTXDR_SIEM_SYSLOG_FACILITY: ${AGENTXDR_SIEM_SYSLOG_FACILITY:-${AGENTDR_SIEM_SYSLOG_FACILITY:-}}
      AGENTXDR_SIEM_SYSLOG_CA_FILE: ${AGENTXDR_SIEM_SYSLOG_CA_FILE:-${AGENTDR_SIEM_SYSLOG_CA_FILE:-}}
      AGENTXDR_CONSOLE_IDLE_MINUTES: ${AGENTXDR_CONSOLE_IDLE_MINUTES:-${AGENTDR_CONSOLE_IDLE_MINUTES:-}}
      AGENTXDR_CONSOLE_ORIGINS: ${AGENTXDR_CONSOLE_ORIGINS:-${AGENTDR_CONSOLE_ORIGINS:-}}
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
