# gVisor on Talos Linux (generic guide)

`sandbox-mcp` requires a RuntimeClass named `gvisor` whose handler is `runsc`
and a node runtime that actually implements it. On Talos Linux the gVisor
`runsc` runtime is provided by the official `siderolabs/gvisor` system
extension. This guide shows the generic steps; replace placeholders with your
Talos version, schematic id, and node names.

> This procedure changes host-level settings and reboots nodes. On a
> single-node cluster expect a short outage. Back up etcd and machine config
> outside git before starting, and never commit machine config secrets.

## Why the extension and the sysctl matter

- gVisor's `systrap` platform needs user namespaces. Talos's KSPP hardening
  default is `user.max_user_namespaces=0`. The `siderolabs/gvisor` extension
  requires relaxing it with a machine config sysctl:
  `user.max_user_namespaces: "11255"` (or another non-zero value).
- This weakens one host hardening default (unprivileged user namespaces become
  available to unprivileged processes on the node). It is required for gVisor
  on Talos without KVM. Document and accept the tradeoff for your environment.
- On hardware without nested virtualization/KVM (for example most cloud ARM64
  instances), only the `systrap`/ptrace platform is available. The extension's
  `runsc-kvm` handler is not usable there; use the `runsc` handler via the
  `gvisor` RuntimeClass.
- gVisor is syscall isolation, not a virtual machine. See
  [threat-model.md](threat-model.md).

## 1. Resolve the extension for your Talos version

The extension must match the Talos release. Inspect the extension image for
your version and confirm it supports your node architecture (`amd64` or
`arm64`):

```sh
TALOS_VERSION=v1.12.5   # replace with your Talos version
crane export ghcr.io/siderolabs/extensions:${TALOS_VERSION} - | tar x -O image-digests | grep gvisor
```

Record the gVisor extension digest/version for your release notes. Image
Factory resolves `siderolabs/gvisor` to the matching extension for the Talos
version baked into the installer.

## 2. Create a Talos Image Factory schematic

Create `schematic.yaml` (no secrets):

```yaml
customization:
  systemExtensions:
    officialExtensions:
      - siderolabs/gvisor
```

Submit it to Image Factory to get a schematic id:

```sh
curl -sS -X POST https://factory.talos.dev/schematics \
  -H 'Content-Type: application/yaml' \
  --data-binary @schematic.yaml
# {"id":"<schematic-id>"}
```

The installer image is then:

```text
factory.talos.dev/installer/<schematic-id>:<talos-version>
```

Verify the installer image exists for your architecture before rebooting.

## 3. Relax the sysctl in the machine config

Patch the machine config for the nodes that will run gVisor workloads (in a
maintenance window). Apply the sysctl using whatever mechanism your Talos
setup uses (`talosctl patch machineconfig`, a config patch in your GitOps
repo, etc.):

```yaml
machine:
  sysctls:
    user.max_user_namespaces: "11255"
```

Note the security tradeoff: this overrides the KSPP default `0`. Keep the
value as small as practical and document the exception in your own change
record.

## 4. Upgrade the node to the custom installer

Back up the current machine config and an etcd snapshot first. On a
single-node control plane the API server, etcd, and workloads will be briefly
unavailable during the upgrade.

```sh
talosctl upgrade --nodes <node-ip> --image factory.talos.dev/installer/<schematic-id>:<talos-version>
talosctl health --nodes <node-ip> --wait-timeout 10m
```

After Talos is healthy, apply the `RuntimeClass` from this repository:

```sh
kubectl apply -f deploy/kustomize/runtimeclass-gvisor.yaml
kubectl get runtimeclass gvisor -o yaml
```

The manifest sets `handler: runsc` and schedules on `kubernetes.io/os: linux`.
If only a subset of nodes run the extension, add a `nodeSelector` for those
nodes to the `RuntimeClass` (or to the sandbox pods).

## 5. Verify gVisor is actually used

Run a throwaway Pod with `runtimeClassName: gvisor` and check that the kernel
identity is gVisor's, not the host kernel:

```sh
kubectl run gvisor-check --rm -it --restart=Never \
  --image=busybox:1.36 \
  --overrides='{"spec":{"runtimeClassName":"gvisor"}}' \
  -- sh -c 'uname -r; cat /proc/version'
```

Expected: the output identifies gVisor (for example a `4.4.0` gVisor kernel and
a `/proc/version` containing `gVisor`). If it shows your Talos kernel, the
Pod ran under `runc` — stop and fix the runtime before deploying `sandbox-mcp`.

Then verify the sandbox path end to end. From the repository:

```sh
# After deploying the base/overlay and labeling a client pod
kubectl -n sandbox-mcp logs deploy/sandbox-mcp | tail -n 20
# Use the smoke scripts against a test cluster (review them first)
SANDBOX_NAMESPACE=sandbox-workloads ./tests/smoke/isolation-egress.sh
```

## 6. Rollback

1. Scale or delete the `sandbox-mcp` Deployment (and delete any active sandbox
   Pods) so no new sandboxes are requested.
2. Revert the `user.max_user_namespaces` machine config sysctl.
3. Upgrade the node back to the stock Talos installer image (or the previous
   installer) and reboot.
4. Delete the `RuntimeClass/gvisor` if you are not using it elsewhere.

## Operational notes

- **Single-node reboot window.** A single-node control plane loses API, etcd,
  and workloads during the upgrade. Pick a quiet window.
- **CNI policy support.** Confirm your CNI (or `kube-network-policies` on
  Talos) enforces NetworkPolicy egress rules for gVisor Pods before relying on
  the private-CIDR/metadata exclusions. Test with a throwaway gVisor Pod.
- **Compatibility.** Some syscalls or tools behave differently or slower under
  gVisor. Keep the sandbox image's `apt-get`, `pip`, and `npm` working; prefer
  documenting compatibility limits over weakening isolation.
