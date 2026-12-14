#!/usr/bin/env bash
# Patch Envoy Wasm plugin configuration from wasm_plugin_config.json (Phase 1.5 inline suffix).
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

WASM_CONFIG="${1:-${EDGE_POLICY_DIR:-$ROOT/config/dynamic}/wasm_plugin_config.json}"
LISTENERS="${LISTENERS_YAML:-$ROOT/config/dynamic/listeners.yaml}"
ENVOY_YAML="${ENVOY_YAML:-$ROOT/config/envoy.yaml}"
# Colon-separated extra Envoy YAML files (HA profile: envoy-a.yaml, envoy-b.yaml).
ENVOY_PATCH_EXTRA_YAMLS="${ENVOY_PATCH_EXTRA_YAMLS:-$ROOT/config/envoy-a.yaml:$ROOT/config/envoy-b.yaml}"
export ENVOY_PATCH_EXTRA_YAMLS

if [[ ! -f "$WASM_CONFIG" ]]; then
  echo "ERROR: wasm_plugin_config.json not found at: $WASM_CONFIG" >&2
  echo "Run edge-policy snapshot rebuild first (POST /admin/edge-policy/rebuild?sync=true)." >&2
  exit 1
fi

if [[ ! -f "$LISTENERS" ]]; then
  echo "ERROR: listeners.yaml not found at: $LISTENERS" >&2
  exit 1
fi

section() { printf '\n==> %s\n' "$1"; }

section "Patching Wasm plugin config into Envoy YAML"
_patch_python() {
  python3 - "$WASM_CONFIG" "$LISTENERS" "$ENVOY_YAML" <<'PY'
import json
import os
import re
import sys
from pathlib import Path

wasm_cfg_path = Path(sys.argv[1])
listeners_path = Path(sys.argv[2])
envoy_path = Path(sys.argv[3])

payload = json.loads(wasm_cfg_path.read_text(encoding="utf-8"))
compact = json.dumps(payload, separators=(",", ":"))


def patch_file(path: Path) -> bool:
    text = path.read_text(encoding="utf-8")
    lines = text.splitlines()
    patched = False
    i = 0
    while i < len(lines):
        if "value: |" in lines[i] and i + 1 < len(lines):
            next_line = lines[i + 1]
            if '"policy_dir"' in next_line or "policy_dir" in next_line:
                indent = re.match(r"^(\s+)", next_line)
                pad = indent.group(1) if indent else "                  "
                lines[i + 1] = f"{pad}{compact}"
                patched = True
                break
        i += 1
    if not patched:
        return False
    path.write_text("\n".join(lines) + ("\n" if text.endswith("\n") else ""), encoding="utf-8")
    return True


ok = patch_file(listeners_path)
if envoy_path.is_file():
    ok = patch_file(envoy_path) and ok
for extra in (os.environ.get("ENVOY_PATCH_EXTRA_YAMLS") or "").split(":"):
    extra = extra.strip()
    if extra:
        p = Path(extra)
        if p.is_file():
            ok = patch_file(p) and ok

if not ok:
    print("ERROR: could not locate Wasm configuration value: | block in YAML", file=sys.stderr)
    sys.exit(1)

print(f"OK: patched {listeners_path}")
if envoy_path.is_file():
    print(f"OK: patched {envoy_path}")
print(f"  enforce={payload.get('enforce')} shadow={payload.get('shadow')} bundle_len={len(payload.get('policy_bundle', ''))}")
PY
}

if ! _patch_python 2>/dev/null; then
  echo "Host patch failed (often root-owned listeners.yaml); retrying via Docker as root..."
  WASM_IN_REPO="/repo/${WASM_CONFIG#$ROOT/}"
  LISTENERS_IN_REPO="/repo/${LISTENERS#$ROOT/}"
  ENVOY_IN_REPO="/repo/${ENVOY_YAML#$ROOT/}"
  docker run --rm --user root -i \
    -e "ENVOY_PATCH_EXTRA_YAMLS=${ENVOY_PATCH_EXTRA_YAMLS//$ROOT/\/repo}" \
    -v "$ROOT:/repo" -w /repo python:3.12-slim \
    python3 - "$WASM_IN_REPO" "$LISTENERS_IN_REPO" "$ENVOY_IN_REPO" <<'PY'
import json
import os
import re
import sys
from pathlib import Path

wasm_cfg_path = Path(sys.argv[1])
listeners_path = Path(sys.argv[2])
envoy_path = Path(sys.argv[3])
payload = json.loads(wasm_cfg_path.read_text(encoding="utf-8"))
compact = json.dumps(payload, separators=(",", ":"))

def patch_file(path: Path) -> bool:
    text = path.read_text(encoding="utf-8")
    lines = text.splitlines()
    for i in range(len(lines)):
        if "value: |" in lines[i] and i + 1 < len(lines) and "policy_dir" in lines[i + 1]:
            indent = re.match(r"^(\s+)", lines[i + 1])
            pad = indent.group(1) if indent else "                  "
            lines[i + 1] = f"{pad}{compact}"
            path.write_text("\n".join(lines) + ("\n" if text.endswith("\n") else ""), encoding="utf-8")
            return True
    return False

if not patch_file(listeners_path):
    sys.exit("could not patch listeners.yaml")
if envoy_path.is_file():
    patch_file(envoy_path)
for extra in (os.environ.get("ENVOY_PATCH_EXTRA_YAMLS") or "").split(":"):
    extra = extra.strip()
    if extra:
        p = Path(extra)
        if p.is_file():
            patch_file(p)
print("patched ok via docker")
PY
fi

if [[ "${ENVOY_PATCH_NO_RESTART:-}" == "1" || "${ENVOY_PATCH_NO_RESTART:-}" == "true" ]]; then
  section "Skipping Envoy container restart (ENVOY_PATCH_NO_RESTART set; sidecar will drain admins)"
  echo "OK: YAML patched only"
  exit 0
fi

section "Restart Envoy (HA profile)"
COMPOSE=(docker compose -p swg-project -f docker-compose.yml -f docker-compose.ha-data.yml --profile ha)
if docker ps --format '{{.Names}}' | grep -q 'envoy-a'; then
  "${COMPOSE[@]}" restart envoy-a envoy-b haproxy
  sleep 12
  echo "OK: envoy-a envoy-b haproxy restarted"
else
  echo "WARN: HA Envoy containers not running; restart manually after stack is up"
fi

section "Tail Wasm configure logs (expect L1 active, not disk skip)"
docker logs swg-project-envoy-a-1 2>&1 | grep -E 'Wasm policy|wasm32:|swg_l1_suffix|plugin policy' | tail -15 || true

echo ""
echo "Done. Verify with: make browser-proxy-media-validation"
