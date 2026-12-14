#!/usr/bin/env bash
# FB-A-007 dry-run: fail if application secrets would ship on a sealed disk.
# Usage: ROOT=/path/to/tree ./scripts/community/preflight-seal.sh
set -euo pipefail
ROOT="${ROOT:-$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)}"
fail=0
hit() { echo "FAIL: $1" >&2; fail=1; }

if [[ -f "${ROOT}/config/jwt/private.pem" ]]; then
  hit "config/jwt/private.pem present (must generate on first boot)"
fi
if [[ -f "${ROOT}/config/jwt/public.pem" ]]; then
  hit "config/jwt/public.pem present (must generate on first boot)"
fi
if [[ -f "${ROOT}/.env" ]]; then
  hit ".env present (must generate from .env.example on first boot)"
fi
if [[ -f "${ROOT}/config/license/vendor_ed25519.pem" ]]; then
  hit "vendor_ed25519.pem must never ship"
fi
if [[ -d "${ROOT}/.git" ]]; then
  hit ".git present (strip before seal)"
fi
if [[ -d "${ROOT}/monitoring/prometheus/secrets" ]]; then
  prom_secret=$(find "${ROOT}/monitoring/prometheus/secrets" -type f ! -name '.gitkeep' 2>/dev/null | head -n 1 || true)
  [[ -z $prom_secret ]] || hit "monitoring/prometheus/secrets is not empty ($prom_secret)"
fi
lab_ip_hit=$(
  grep -R -nE '192\.168\.122\.(78|79|244)' "${ROOT}/config" \
    --include='*.yaml' --include='*.yml' --include='*.json' --include='*.env' 2>/dev/null \
    | grep -v example | head -n 1 || true
)
if [[ -n $lab_ip_hit ]]; then
  hit "lab IP 192.168.122.78/.79/.244 found under config/ ($lab_ip_hit)"
fi
if [[ "${fail}" -ne 0 ]]; then
  echo "preflight-seal: FAIL (do not export qcow2)" >&2
  exit 1
fi
echo "preflight-seal: PASS"
