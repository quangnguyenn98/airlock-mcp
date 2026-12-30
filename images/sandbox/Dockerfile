# Multi-language sandbox image for gVisor sandboxes.
#
# - Multi-arch: linux/amd64 and linux/arm64 (pinned multi-arch index digests).
# - Runs as root inside gVisor by design so apt-get, pip, and npm work; the
#   rootfs is writable and ephemeral, and the pod has no host mounts, no
#   ServiceAccount token, and no access to private cluster networks.
# - The entrypoint is `sleep infinity`; commands are executed via `kubectl`
#   style `pods/exec`, not a long-lived daemon.

# Node.js 26 binaries (official Node image) are copied into the Python
# image so both runtimes are pinned while sharing one Debian bookworm base.
FROM node:26-bookworm-slim@sha256:91800df00693b328158b9ed5ed77eb28d63afdba500fed37789eed57dc17e214 AS node

# Deno binary-only image. Installed because yt-dlp's YouTube extractor (EJS)
# requires a JavaScript runtime and enables Deno by default; Node is present
# but yt-dlp will not use it without an explicit --js-runtimes flag.
FROM denoland/deno:bin-2.9.10@sha256:dcadea25f8b10026c9242f00d966e51563ef3adaee5d25cc9d2ae416835980c6 AS deno

# Python 3.15 + pip + venv on Debian bookworm slim.
FROM python:3.15-slim-bookworm@sha256:d774b04182cb28e408cc2857045ca7de23fcd4e813e901ea7c7038c0f43c8017

LABEL org.opencontainers.image.title="sandbox-image" \
      org.opencontainers.image.description="Multi-language sandbox rootfs for sandbox-mcp (gVisor)" \
      org.opencontainers.image.licenses="Apache-2.0" \
      org.opencontainers.image.source="https://github.com/quangnguyenn98/airlock-mcp"

COPY --from=node /usr/local/bin/node /usr/local/bin/node
COPY --from=node /usr/local/lib/node_modules /usr/local/lib/node_modules
COPY --from=deno /deno /usr/local/bin/deno
RUN ln -sf ../lib/node_modules/npm/bin/npm-cli.js /usr/local/bin/npm \
    && ln -sf ../lib/node_modules/npm/bin/npx-cli.js /usr/local/bin/npx \
    && ln -sf ../lib/node_modules/corepack/dist/corepack.js /usr/local/bin/corepack

RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        bash \
        build-essential \
        ca-certificates \
        curl \
        file \
        git \
        jq \
        less \
        libstdc++6 \
        procps \
        ripgrep \
        unzip \
        wget \
        xz-utils \
        zip \
    && rm -rf /var/lib/apt/lists/* \
    && python3 -m pip install --no-cache-dir --upgrade "setuptools==84.2.1" \
    && python3 -m pip --version \
    && python3 -m venv /tmp/venv-check \
    && rm -rf /tmp/venv-check \
    && node --version \
    && npm --version \
    && deno --version \
    && git --version \
    && rg --version \
    && jq --version

# Root inside gVisor with a writable ephemeral rootfs. HOME and TMPDIR are
# also set by the pod spec; defaults here keep interactive use consistent.
ENV HOME=/workspace \
    TMPDIR=/tmp \
    LANG=C.UTF-8 \
    LC_ALL=C.UTF-8 \
    DEBIAN_FRONTEND=noninteractive \
    PIP_DISABLE_PIP_VERSION_CHECK=1

RUN mkdir -p /workspace /tmp \
    && chmod 1777 /tmp \
    && chmod 0755 /workspace

WORKDIR /workspace

# No long-lived service: the pod is kept alive and `sandbox-mcp` execs into it.
CMD ["sleep", "infinity"]
