# syntax=docker/dockerfile:1.7
# Multi-stage static build of sandbox-mcp for a non-root distroless runtime.
#
# - Multi-arch: linux/amd64 and linux/arm64 (pinned multi-arch index digests).
# - Built for the musl target with rustls only (no OpenSSL), producing a fully
#   static binary that runs on distroless/static.
# - Runs as the distroless nonroot user (uid 65532), read-only rootfs, no shell.

FROM rust:1.100.1-alpine@sha256:1906bb6dd3d6de828a5b0707f06fb35c1f1de4e79c3bceb0193df54e7caa6d32 AS builder

RUN apk add --no-cache gcc make musl-dev perl

WORKDIR /build

COPY Cargo.toml Cargo.lock rust-toolchain.toml ./

# Prefetch and compile dependencies against stub sources. This layer is cached
# by BuildKit/registry layer cache (for example type=gha) as long as the
# manifests and lockfile do not change, so source-only changes only rebuild
# the local crate.
RUN mkdir -p src \
    && printf 'fn main() {}\n' > src/main.rs \
    && : > src/lib.rs \
    && cargo build --release --locked \
    && rm -rf src

COPY src ./src

# Source files can have mtimes older than the stub build artifacts, which makes
# Cargo consider the stub binary up to date. Force a rebuild of the local
# package and verify we did not ship the dependency-prefetch stub.
RUN touch src/main.rs src/lib.rs \
    && cargo clean --release -p sandbox-mcp \
    && cargo build --release --locked \
    && ./target/release/sandbox-mcp --version | grep -q '^sandbox-mcp ' \
    && test "$(stat -c%s target/release/sandbox-mcp)" -gt 1000000

FROM gcr.io/distroless/static-debian12:nonroot@sha256:afa5c872c891853ca7fcf1f12c3edb23f7eeef36189728842dd51042ff57f7ab

LABEL org.opencontainers.image.title="sandbox-mcp" \
      org.opencontainers.image.description="MCP server exposing ephemeral gVisor sandboxes on Kubernetes" \
      org.opencontainers.image.licenses="Apache-2.0" \
      org.opencontainers.image.source="https://github.com/quangnguyenn98/airlock-mcp"

COPY --from=builder /build/target/release/sandbox-mcp /usr/local/bin/sandbox-mcp

USER 65532:65532
EXPOSE 8080 9090

ENTRYPOINT ["/usr/local/bin/sandbox-mcp"]
