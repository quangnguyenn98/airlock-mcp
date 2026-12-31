# Security policy

## Reporting a vulnerability

Please report security issues **privately** using GitHub's private
vulnerability reporting for this repository:

1. Open the repository's **Security** tab.
2. Select **Report a vulnerability** (GitHub Security Advisories).
3. Include a description, affected version/commit, reproduction steps, and
   impact.

Do **not** open a public issue, discussion, or pull request for a suspected
vulnerability, and do not include real secrets, tokens, or cluster credentials
in a report. If GitHub private reporting is unavailable, contact the
maintainer through the repository's listed security contact placeholder:
`[maintainer contact placeholder]`.

We will acknowledge the report, investigate, and coordinate disclosure and a
fix with you. Please allow time for a release before public disclosure.

## Supported versions

Only the latest released minor version receives security fixes during the
pre-1.0 phase.

## Scope

In scope:

- Authentication bypass, token disclosure, or auth/rate-limit audit identity
  confusion in `sandbox-mcp` (single and multi-token modes).
- Sandbox escapes from the gVisor sandbox Pod to the host, cluster, or
  `sandbox-mcp` Pod, including path/symlink escapes in upload/download and
  capability/volume/network misconfigurations in the generated Pod spec or
  manifests.
- Denial of service that bypasses sandbox limits (output, file size, timeout,
  concurrency, TTL, resource limits).
- Leakage of secrets or unbounded content in logs or metrics.

Out of scope:

- Vulnerabilities in Kubernetes, gVisor/runsc, the container runtime, the
  kernel, or third-party agents (report those upstream).
- Misconfiguration of a downstream deployment that weakens the documented
  security model (for example allowing `runc`, removing the admission policy,
  granting broader RBAC, or exposing `/mcp` without the bearer token and
  NetworkPolicy restrictions).
- Issues that require an attacker to already control the cluster control plane
  or the `sandbox-mcp` Pod.

## Security model summary

See [docs/threat-model.md](docs/threat-model.md) for the detailed model.

- Sandboxed code is untrusted. The sandbox is designed to have no credentials,
  no ServiceAccount token, no host mounts, no PVC, and no access to private
  cluster networks or cloud metadata.
- gVisor is strong syscall isolation but not a full virtual-machine boundary.
- Root inside the sandbox is intentional (package installation) and limited to
  the ephemeral gVisor container.
- Admission fails closed without `runtimeClassName: gvisor`; `runc` is never an
  accepted fallback. The server also fails closed at startup unless the
  sandbox namespace carries `sandbox-mcp.io/admission-policy=enforced`, which
  the admission policy binding selects (the policy enforces a defined Pod field
  subset; gVisor and Pod Security admission remain defense in depth).
- Bearer tokens are compared in constant time against every configured token;
  `parse_bearer` trims surrounding optional whitespace around the credential.
  Under the failed-auth throttle threshold missing/invalid tokens get a generic
  `401`; beyond it (default 60 failures/min, `0` disables) they get `429` with
  `Retry-After` and JSON `RATE_LIMITED` and per-request `auth_failed` warnings
  are suppressed; valid tokens are unaffected. Token values and `Authorization`
  headers are never logged. Optional multi-token identities carry a `token_id`
  into logs/metrics and can have per-token rate limits (`429` with
  `Retry-After` and JSON `RATE_LIMITED`). Config is read once at startup, so
  token rotation requires a pod restart; rate-limit buckets are in-process
  memory and reset on restart.
- This is a single-operator design, not a hardened multi-tenant sandbox
  service.
