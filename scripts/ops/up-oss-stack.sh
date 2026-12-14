#!/usr/bin/env bash
# Community sku-25 full single-node stack (25-seat cap).
# Profiles: single + obs-lite (+ Admin UI via docker-compose.oss.yml).
# Default: no-GPU Triton overlay (community hosts rarely have nvidia runtime).
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "${ROOT}"

SLIM=0
APPLY_SKU25=0
SEED_MILVUS=0
WITH_GPU=0
while [[ $# -gt 0 ]]; do
  case "$1" in
    --slim) SLIM=1; shift ;;
    --with-gpu) WITH_GPU=1; shift ;;
    --with-obs)
      shift
      ;;
    --apply-sku-25) APPLY_SKU25=1; shift ;;
    --seed-milvus) SEED_MILVUS=1; shift ;;
    -h|--help)
      cat <<'EOF'
Usage: up-oss-stack.sh [--slim] [--with-gpu] [--apply-sku-25] [--seed-milvus]

  Default: full community stack (single + obs-lite + Admin UI :8081) with no-GPU Triton.
  --slim:     profile single only (no Prometheus/Grafana/Admin UI overlay).
  --with-gpu: use nvidia runtime for Triton (requires toolkit).
  Prereq:     cp config/oss.env.example .env  &&  JWT PEMs in config/jwt/
EOF
      exit 0
      ;;
    *) echo "ERROR: unknown arg $1" >&2; exit 2 ;;
  esac
done

# Prefer OSS pack defaults for compose interpolation when no active overlay yet.
if [[ -f config/sku/active.env ]]; then
  set -a
  # shellcheck disable=SC1091
  source config/sku/active.env
  set +a
elif [[ -f config/sku/sku-25.env ]]; then
  set -a
  # shellcheck disable=SC1091
  source config/sku/sku-25.env
  set +a
fi

export SWG_ADMIN_URL="${SWG_ADMIN_URL:-http://127.0.0.1:8000}"
export GF_SERVER_ROOT_URL="${GF_SERVER_ROOT_URL:-http://127.0.0.1:8081/grafana/}"

# --- Preflight (oss25 A1/A4/A5) ---
if [[ ! -f .env ]]; then
  echo "ERROR: missing .env — copy config/oss.env.example and set secrets:" >&2
  echo "  cp config/oss.env.example .env" >&2
  exit 1
fi
if ! grep -qE '^ADMIN_PASSWORD_HASH=.+' .env 2>/dev/null; then
  echo "ERROR: .env must set ADMIN_PASSWORD_HASH=..." >&2
  exit 1
fi
if grep -qE 'ADMIN_PASSWORD_HASH=REPLACE_WITH_BCRYPT_HASH' .env 2>/dev/null; then
  echo "ERROR: replace ADMIN_PASSWORD_HASH placeholder in .env" >&2
  exit 1
fi
if [[ ! -f config/jwt/private.pem || ! -f config/jwt/public.pem ]]; then
  echo "ERROR: missing config/jwt/{private,public}.pem — copy from *.pem.example and generate real keys" >&2
  echo "  See config/jwt/README.md" >&2
  exit 1
fi
if [[ ! -f config/my_wasm_filter.wasm ]]; then
  echo "ERROR: missing config/my_wasm_filter.wasm — build with scripts/build-wasm-filter.sh" >&2
  exit 1
fi
if [[ -f config/license/vendor_ed25519.pem ]]; then
  echo "WARN: config/license/vendor_ed25519.pem present — must NOT ship in community images (seal checklist)" >&2
fi

# Ensure Envoy TLS material exists (self-signed OK for lab community images).
if [[ ! -s certs/server.key || ! -s certs/server.crt ]]; then
  echo "==> Generating self-signed certs/server.{crt,key}"
  mkdir -p certs
  openssl genrsa -out certs/server.key 2048
  openssl req -new -x509 -key certs/server.key -out certs/server.crt -days 825 \
    -subj "/CN=amastan-community/O=Amastan/C=US"
  cp -f certs/server.crt certs/ca.crt
  cp -f certs/server.key certs/ca.key
  chmod 644 certs/server.key certs/server.crt certs/ca.key certs/ca.crt
fi

chmod +x scripts/ops/ensure-prometheus-metrics-token.sh 2>/dev/null || true
if [[ "${SLIM}" -eq 0 ]]; then
  ./scripts/ops/ensure-prometheus-metrics-token.sh || {
    echo "WARN: prometheus metrics token not minted; continuing" >&2
  }
fi

COMPOSE=(docker compose -p swg-project -f docker-compose.yml)
# Community default: no nvidia runtime (A2).
if [[ "${WITH_GPU}" -eq 0 ]]; then
  COMPOSE+=(-f docker-compose.no-gpu.local.yml)
fi
# Soft Triton health when model weights are not yet provisioned.
if [[ -f docker-compose.oss-ml-soft.yml ]]; then
  COMPOSE+=(-f docker-compose.oss-ml-soft.yml)
fi
PROFILES=(--profile single)
if [[ "${SLIM}" -eq 0 ]]; then
  COMPOSE+=(-f docker-compose.oss.yml)
  PROFILES+=(--profile obs-lite)
fi

echo "==> Starting the sidecar before rendering Envoy configuration"
"${COMPOSE[@]}" "${PROFILES[@]}" up -d --build sidecar
SIDECAR_CONTAINER=swg-project-sidecar-1 SWG_SKIP_LAB_WASM_DEFAULTS=1 \
  "${ROOT}/scripts/appliance/sync-envoy-wasm-from-sidecar.sh" --prepare-only

echo "==> Community sku-25: ${COMPOSE[*]} ${PROFILES[*]} up -d"
"${COMPOSE[@]}" "${PROFILES[@]}" up -d --build

if [[ "${APPLY_SKU25}" -eq 1 ]]; then
  chmod +x scripts/ops/amastanctl
  SWG_ADMIN_URL="${SWG_ADMIN_URL}" ./scripts/ops/amastanctl apply-sku 25 --apply --confirm
fi

if [[ "${SEED_MILVUS}" -eq 1 ]]; then
  echo "==> Seeding Milvus"
  python3 scripts/ops/seed_milvus.py || echo "WARN: seed_milvus.py failed" >&2
fi

echo "Community stack up (sku-25, 25-seat cap)."
echo "  Sidecar:    http://127.0.0.1:8000"
echo "  Admin UI:   http://127.0.0.1:${ADMIN_UI_PORT:-8081}  << console (not Envoy)"
echo "  Envoy proxy:http://127.0.0.1:8080 / :9443"
echo "  Prometheus: http://127.0.0.1:9090"
echo "  Grafana:    http://127.0.0.1:3002"
echo "Verify: ./scripts/ops/verify-oss-stack.sh"
echo "Seal:   docs/ops/community-appliance-seal.md"
