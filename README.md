# sandbox-mcp

An MCP server that gives AI agents on-demand, isolated code-execution sandboxes
on Kubernetes using [gVisor](https://gvisor.dev/).

`sandbox-mcp` runs as a small Rust service in your cluster. It creates ephemeral
`RuntimeClass: gvisor` Pods in a dedicated namespace, exposes a small MCP tool
surface (`create`, `exec`, `upload`, `download`, `status`, `destroy`), and
enforces lifecycle, resource, network, and file-transfer limits. Sandbox Pods
never mount the caller's workspace or credentials; files move only through
explicit bounded upload/download tools.

## Status

Early development. APIs, manifests, and limits may change before v0.1.0.

## Design at a glance

- **Backend-agnostic core**: a `SandboxBackend` trait with a Kubernetes gVisor
  backend in v1. Additional backends (for example an off-host microVM daemon)
  can be added without changing the MCP tool contract.
- **Ephemeral by default**: per-task sandboxes with idle TTL and hard maximum
  lifetime, plus explicit `sandbox_destroy`.
- **No implicit trust**: no ServiceAccount token, no PVC, no host mounts, no
  privileged mode, no access to private networks or cloud metadata.
- **Explicit data boundary**: sandbox starts empty; text/base64 files move only
  through size-limited `sandbox_upload` and `sandbox_download`.
- **Fail closed**: an admission policy requires `runtimeClassName: gvisor`;
  plain `runc` is never accepted as a fallback.
- **Observability**: structured JSON logs and Prometheus metrics.

## Security caveats

gVisor provides strong syscall isolation but is **not** a full virtual-machine
boundary. Sandboxes intentionally run as root inside gVisor with a writable
ephemeral rootfs so package installation works. This project is designed for a
single-operator or trusted-control-plane deployment; it is not a hardened
multi-tenant sandbox service. See [docs/threat-model.md](docs/threat-model.md).

## Repository layout

```text
deploy/kustomize/       generic base manifests (namespace, RuntimeClass, RBAC,
                        quota, LimitRange, admission policy, NetworkPolicies,
                        Deployment, Service, ServiceMonitor)
deploy/helm/            optional chart wrapper (if provided)
images/sandbox/         pinned multi-language sandbox image
images/sandbox-mcp/     multi-stage Rust build -> distroless image
src/                    MCP server, tool handlers, backend trait + Kubernetes backend
examples/               example MCP client configuration with placeholders
docs/                   threat model, Talos/gVisor setup, backend notes, client setup
tests/                  unit tests and isolation/egress smoke tests
.github/workflows/      lint, test, audit, scan, build, sign, SBOM, publish
```

## License

Apache-2.0. See [LICENSE](LICENSE).
