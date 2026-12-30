# Contributing

Thanks for your interest in improving `airlock-mcp` (`sandbox-mcp`). Issues
and pull requests are welcome.

## Ground rules

- Be respectful and constructive. Security issues must follow
  [SECURITY.md](SECURITY.md), not public issues.
- Keep the public repository generic: no personal names, domains, emails, IPs,
  cluster contexts, private registry paths, or secrets in code, examples,
  manifests, tests, or commit messages. Use placeholders
  (`example.invalid`, `198.51.100.0/24`, `REPLACE_ME`).
- Do not weaken the security defaults (bearer auth, `runtimeClassName: gvisor`,
  pod hardening, NetworkPolicies, admission policy, or limits) without a clear
  threat-model discussion in the change.
- By contributing you agree that your contributions are licensed under
  Apache-2.0 (see [LICENSE](LICENSE)).

## Development setup

1. Install Rust via [rustup](https://rustup.rs/). The pinned toolchain is in
   `rust-toolchain.toml` (Rust 1.100.1 with rustfmt and clippy).
2. Install `kustomize` (v5+), `yamllint`, and optionally Docker with buildx for
   image builds.

Run the local checks before opening a pull request:

```sh
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test
cargo build --release
kustomize build deploy/kustomize > /tmp/sandbox-mcp.yaml
kustomize build deploy/overlays/example > /tmp/sandbox-mcp-overlay.yaml
kustomize build deploy/kustomize/optional/monitoring > /tmp/servicemonitor.yaml
yamllint -c .yamllint.yaml deploy .github
```

If you change `Cargo.toml` or `Cargo.lock`, also run `cargo deny check` and
`cargo audit` if you have them installed (CI runs both).

## Testing

- Prefer unit tests with `FakeBackend`. `cargo test` must pass without a
  Kubernetes cluster or Docker daemon.
- The Kubernetes backend's Pod-spec builder and the embedded Python
  upload/download helper are unit-tested in `src/backend/kubernetes.rs`.
- `tests/zeroclaw_http_compat.rs` covers the HTTP transport contract
  (initialize, notifications, SSE parsing, `Mcp-Session-Id`, tool calls).
- Do not add automatic cluster-mutating tests to `cargo test`. Manual smoke
  scripts in `tests/smoke/` require an explicit test cluster and are run
  manually; review them before running.
- When changing limits or security context fields, update the tests,
  `deploy/kustomize/admission-policy.yaml`, and docs together.

## Pull requests

- Keep changes focused and explain the motivation and security impact.
- Update README/docs when behavior, configuration, tools, or manifests change.
- Add or update tests for bug fixes and features.
- Make sure no secrets or personal identifiers are committed (CI runs
  `gitleaks` and a hygiene check).
- Releases and image publishing are performed by maintainers from tags using
  `.github/workflows/release.yml`.
