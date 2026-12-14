#!/usr/bin/env bash
# Inject saas_rbi_hosts into live wasm_plugin_config.json from DLP_SAAS_RBI_HOSTS.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
CFG="${ROOT}/config/generated/wasm_plugin_config.json"
HOSTS="$(docker exec swg-project-sidecar-a-1 printenv DLP_SAAS_RBI_HOSTS 2>/dev/null || true)"
HOSTS="${HOSTS:-chatgpt.com,openai.com,claude.ai,gemini.google.com}"
python3 - "$CFG" "$HOSTS" <<'PY'
import json, sys
path, hosts = sys.argv[1], sys.argv[2]
doc = json.loads(open(path, encoding="utf-8").read())
doc["saas_rbi_hosts"] = hosts
open(path, "w", encoding="utf-8").write(json.dumps(doc, indent=2, sort_keys=True) + "\n")
print("FACT saas_rbi_hosts=", hosts)
PY
echo "==> restart envoy to pick up wasm + plugin config"
"$ROOT/scripts/appliance/build-wasm-and-restart-envoy.sh"
"$ROOT/scripts/appliance/repair-dataplane-envoy-proxy.sh" >/dev/null || true
echo "patch-wasm-saas-rbi-hosts: done"
