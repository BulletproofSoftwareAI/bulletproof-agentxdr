# AgentXDR collector/control-plane image, published signed on every release
# (ghcr.io/bulletproofsoftwareai/bulletproof-agentxdr; .github/workflows/release.yml).
#
# Base pinned by digest: python 3.12.16-slim-bookworm, pushed 2026-11-24, past the
# 14-day cooldown. Runs as an unprivileged user; all node state (keys, tokens,
# ledger, feed cursors) lives on the /data volume.
FROM python:3.12.16-slim-bookworm@sha256:44cf1793efa7c7a476bb0f2cff81443f4a072c90c1cb127e2924933daa3e8c64

WORKDIR /app
ENV PYTHONUNBUFFERED=1 PIP_DISABLE_PIP_VERSION_CHECK=1 PIP_NO_CACHE_DIR=1 \
    AGENTXDR_DATA_DIR=/data AGENTXDR_STATE_ROOT=/data

# Debian security fixes published after the pinned base (the release scan fails on any
# fixable HIGH or CRITICAL left in the image).
RUN apt-get update \
    && apt-get upgrade -y --no-install-recommends \
    && rm -rf /var/lib/apt/lists/*

# Install the hash-pinned runtime set first for layer caching.
COPY requirements.txt ./
RUN pip install --require-hashes -r requirements.txt

COPY pyproject.toml README.md LICENSE ./
COPY src ./src
RUN pip install --no-deps . \
    && rm -rf /app/src /app/build \
    && groupadd --system --gid 10001 agentxdr \
    && useradd --system --uid 10001 --gid agentxdr --home-dir /data --shell /usr/sbin/nologin agentxdr \
    && mkdir -p /data && chown agentxdr:agentxdr /data && chmod 0700 /data

USER 10001:10001
VOLUME ["/data"]
EXPOSE 8701
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD ["python", "-c", "import sys, urllib.request; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:8701/health', timeout=4).status == 200 else 1)"]
ENTRYPOINT ["agentxdr"]
CMD ["serve", "--host", "0.0.0.0", "--port", "8701"]
