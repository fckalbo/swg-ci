#!/usr/bin/env bash
# W3-P: remove leftover Docker networks named tmp*_default that packs/image
# tests can leave behind when a compose project directory was a mktemp folder.
# Safe to run when Docker is absent (no-op). Never touches product networks.
set -euo pipefail

if ! command -v docker >/dev/null 2>&1; then
  exit 0
fi

mapfile -t nets < <(docker network ls --format '{{.Name}}' 2>/dev/null | grep -E '^tmp[^[:space:]]*_default$' || true)
if [[ ${#nets[@]} -eq 0 ]]; then
  exit 0
fi

removed=0
for n in "${nets[@]}"; do
  if docker network rm "$n" >/dev/null 2>&1; then
    echo "removed leftover compose network: $n"
    removed=$((removed + 1))
  else
    echo "WARN: could not remove leftover compose network: $n" >&2
  fi
done
echo "cleanup-tmp-compose-networks: removed $removed"
