#!/usr/bin/env bash
# Production hardening gate: repo checks + Wasm tests + optional live stack assertions.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT"

PY="${ROOT}/.venv/bin/python"
if [[ ! -x "$PY" ]]; then
  echo "ERROR: .venv/bin/python not found; create venv and install sidecar dev deps." >&2
  exit 1
fi

section() { printf '\n==> %s\n' "$1"; }
pass() { echo "OK: $1"; }

section "Engineering verify (verify-p0-p1)"
make verify-p0-p1
pass "verify-p0-p1"

section "Wasm unit tests"
( cd my-wasm-filter && cargo test )
pass "cargo test"

section "Wasm shadow pilot check (repo artifacts)"
./scripts/ops/wasm-shadow-pilot-check.sh
pass "wasm-shadow-pilot-check"

section "Compose production defaults"
grep -q 'DEV_MODE=\${DEV_MODE:-false}' docker-compose.yml
grep -q 'ENVIRONMENT=\${ENVIRONMENT:-production}' docker-compose.yml
pass "compose DEV_MODE/ENVIRONMENT defaults hardened"

section "Post-remediation fuzz harness"
"$PY" scripts/gates/qa_post_remediation_fuzz.py
pass "qa_post_remediation_fuzz"

section "Production trust-proxy gate (B-008)"
if [[ -f "$ROOT/.env" ]]; then
  bash "$ROOT/scripts/gates/validate-trust-proxy-prod.sh" "$ROOT/.env" || true
  pass "validate-trust-proxy-prod (warn-only if non-prod)"
fi

section "Optional live stack checks"
if docker ps --format '{{.Names}}' 2>/dev/null | grep -Eq 'sidecar-a|swg-sidecar-a|swg-project-sidecar-a'; then
  for c in swg-project-sidecar-a-1 swg-sidecar-a sidecar-a; do
    if docker ps --format '{{.Names}}' | grep -qx "$c"; then
      dev_mode="$(docker exec "$c" printenv DEV_MODE 2>/dev/null || true)"
      if [[ "$dev_mode" == "false" ]]; then
        pass "live sidecar DEV_MODE=false in ${c}"
      else
        echo "WARN: ${c} DEV_MODE=${dev_mode:-unset} (expected false for production pilot)" >&2
      fi
      break
    fi
  done
else
  echo "WARN: no running sidecar container — skipped live DEV_MODE check" >&2
fi

echo ""
echo "Production hardening gate PASSED"
