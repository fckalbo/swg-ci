#!/usr/bin/env bash
# Clear legacy skip-worktree flags that hid runtime Envoy credentials from Git.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT"

files=(
  config/dynamic/wasm_plugin_config.json
  config/envoy-a.yaml
  config/envoy-b.yaml
  config/envoy-standard.yaml
  config/envoy.yaml
  config/envoy-a.yaml.tmpl
  config/envoy-b.yaml.tmpl
  config/envoy-standard.yaml.tmpl
  config/envoy.yaml.tmpl
)

for path in "${files[@]}"; do
  if git ls-files --error-unmatch "$path" >/dev/null 2>&1; then
    git update-index --no-skip-worktree "$path"
    echo "cleared legacy skip-worktree: $path"
  fi
done

echo "Runtime Envoy secrets must be generated under ignored config/generated/."
