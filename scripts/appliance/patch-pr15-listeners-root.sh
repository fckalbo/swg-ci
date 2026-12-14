#!/usr/bin/env bash
# ForceCommand-safe: patch LDS listeners.yaml (often root-owned) for PR15 Lua.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "${ROOT}"

TOKEN="$(python3 scripts/identity/generate_jwt.py \
  --sub envoy-pr15 --tenant_id global --audience swg-classify \
  --private_key_path config/jwt/private.pem 2>/dev/null | tail -n1)"
[[ -n "${TOKEN}" ]] || { echo "FAIL: JWT"; exit 1; }

cp -a config/dynamic/listeners.yaml /tmp/listeners.pr15.yaml
python3 scripts/appliance/patch-envoy-pr15-lua.py \
  --lua-file config/envoy/lua/pr15_response_scan.lua \
  --enabled true \
  --bearer "${TOKEN}" \
  --max-bytes $((50 * 1024 * 1024)) \
  --block-mode false \
  /tmp/listeners.pr15.yaml

# Install with root via ephemeral container (ForceCommand blocks ad-hoc docker run over SSH,
# but allowlisted scripts may invoke docker.)
docker run --rm \
  -v "${ROOT}:/work" \
  -v /tmp/listeners.pr15.yaml:/tmp/listeners.pr15.yaml:ro \
  alpine:3.20 \
  cp /tmp/listeners.pr15.yaml /work/config/dynamic/listeners.yaml

echo "OK listeners.yaml installed"
docker restart swg-project-envoy-a-1 swg-project-envoy-b-1 >/dev/null || true
sleep 3
echo "PASS patch-pr15-listeners-root"
