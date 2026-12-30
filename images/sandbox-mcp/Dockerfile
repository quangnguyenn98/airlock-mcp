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
COPY src ./src

# The alpine rust image targets *-unknown-linux-musl natively, so the resulting
# binary is statically linked for each build platform (amd64 / arm64).
RUN cargo build --release --locked

FROM gcr.io/distroless/static-debian12:nonroot@sha256:afa5c872c891853ca7fcf1f12c3edb23f7eeef36189728842dd51042ff57f7ab

LABEL org.opencontainers.image.title="sandbox-mcp" \
      org.opencontainers.image.description="MCP server exposing ephemeral gVisor sandboxes on Kubernetes" \
      org.opencontainers.image.licenses="Apache-2.0" \
      org.opencontainers.image.source="https://github.com/quangnguyenn98/airlock-mcp"

COPY --from=builder /build/target/release/sandbox-mcp /usr/local/bin/sandbox-mcp

USER 65532:65532
EXPOSE 8080 9090

ENTRYPOINT ["/usr/local/bin/sandbox-mcp"]
