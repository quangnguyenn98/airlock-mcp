#!/usr/bin/env bash
# Fail if tracked files contain deployment-specific identifiers that must not
# appear in the public repository. Keep this list generic: personal names,
# private domains/hosts, homelab environment names, and private paths.
set -euo pipefail

cd "$(dirname "$0")/.."

patterns='merlin|coffinfish|zeroclaw-sandbox|ExternalSecret|OCI Vault|oci-vault|talos-k8s-oracle|memo-prod|10\.0\.0\.11|10\.96\.0\.1|/zeroclaw-data|/Users/'

if git grep -n -I -i -E "$patterns" -- . ':(exclude)ci/hygiene-check.sh'; then
  echo "public hygiene check failed: forbidden personal/environment identifiers found above" >&2
  exit 1
fi

echo "public hygiene check passed"
