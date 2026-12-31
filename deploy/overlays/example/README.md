# Example overlay

This overlay is a template: **replace every placeholder before applying it**.
It shows the minimum changes needed on top of the base in `deploy/kustomize/`.

1. **Bearer token Secret** (never commit it; create it out of band):

   ```sh
   kubectl create namespace sandbox-mcp --dry-run=client -o yaml | kubectl apply -f -
   kubectl -n sandbox-mcp create secret generic sandbox-mcp-token \
     --from-literal=token="$(openssl rand -hex 32)"
   ```

   The token must be at least 16 ASCII characters without whitespace; 32 random
   bytes (64 hex characters) is recommended. The server fails closed if it is
   missing. To mount the token from a file instead, patch the Deployment to set
   `SANDBOX_MCP_TOKEN_FILE` and remove the `SANDBOX_MCP_TOKEN` env var. For
   optional multi-token identities and per-token rate limits, use a separate
   Secret with `SANDBOX_MCP_TOKENS_FILE` (mounted JSON) or `SANDBOX_MCP_TOKENS`
   (inline JSON) and remove `SANDBOX_MCP_TOKEN`; the modes are mutually
   exclusive and token config is read once at startup (rotate by restarting).

2. **Kubernetes API egress CIDR** in `patch-network-egress.yaml`: replace
   `203.0.113.10/32` with the API server endpoint or service VIP your cluster
   uses. If your API server is reached through a ClusterIP service, include both
   the service CIDR VIP (`:443`) and the control-plane endpoint (`:6443`).

3. **Pinned image digests**: replace the `sha256:000...` placeholders in
   `kustomization.yaml` (server image) and `patch-sandbox-image.yaml` (sandbox
   image) with the release digests. The base Deployment image tag tracks the
   crate version, but overlays must pin the server image by digest. The sandbox
   image value in
   `sandbox-mcp-config` is also the only image allowed by the
   `ValidatingAdmissionPolicy`.

4. **Client identity**: label the MCP client pods (for example ZeroClaw) with
   `sandbox-mcp.io/client: "true"` so the server NetworkPolicy allows ingress.
   If your client runs in a different namespace, the base policy already allows
   any namespace that carries the pod label.

5. **Monitoring** (optional): add `../../kustomize/optional/monitoring` to `resources` if
   the Prometheus Operator CRDs are installed, and set the ServiceMonitor label
   your Prometheus selects on.

6. **Node placement**: if only some nodes have the gVisor `runsc` handler,
   add a `nodeSelector` to the `RuntimeClass` `gvisor` or to the sandbox pods.

7. **Multi-sandbox concurrency (optional)**: the base sets
   `SANDBOX_MCP_MAX_SANDBOXES: "1"` and a quota for one active sandbox plus one
   terminating pod (`pods: "2"`). To allow more concurrent sandboxes, add
   `patch-max-sandboxes.yaml` to the `patches` list in `kustomization.yaml` and
   adjust both `SANDBOX_MCP_MAX_SANDBOXES` and the ResourceQuota there. Keep
   `pods = max_sandboxes + 1` and scale aggregate CPU/memory/ephemeral-storage
   as `(max_sandboxes + 1) * per-sandbox limit` (the example uses 4).

Apply with:

```sh
kubectl apply -k deploy/overlays/example
```
