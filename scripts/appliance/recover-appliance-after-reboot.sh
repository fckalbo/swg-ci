#!/usr/bin/env bash
# Post-reboot recovery for lab appliance: mongo keyfile, JWT public key, stack health, proxy.
# Doc 24 §A3: prefer /etc/amastan/runtime.env (written by deploy) so MAIL_ENGINE_URL /
# ALERT_WEBHOOK_URL / compose argv match the last successful deploy.
set -euo pipefail

# F-133: Authorization via 0600 header file (never on curl argv).
# shellcheck disable=SC1091
source "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/../lib/amastan-bearer-hdr.sh"

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT"

# shellcheck disable=SC1091
source "${ROOT}/scripts/appliance/lib-runtime-env.sh"

FALLBACK_COMPOSE="docker compose -p swg-project -f docker-compose.yml -f docker-compose.no-gpu.local.yml -f docker-compose.lab-appliance.yml -f docker-compose.stabilization.yml -f compose/archive/docker-compose.email.yml -f compose/archive/docker-compose.ha-data.yml --profile appliance --profile ha --profile ha-redundant --profile email"
COMPOSE="${FALLBACK_COMPOSE}"
# Same path resolution as deploy ( /etc/amastan or ${ROOT}/config/dynamic/runtime.env ).
if amastan_load_runtime_env; then
  if [[ -n "${SWG_COMPOSE_CMD:-}" ]]; then
    COMPOSE="${SWG_COMPOSE_CMD}"
  fi
  echo "OK: loaded ${AMASTAN_RUNTIME_ENV} (layout=${SWG_LAYOUT:-?} MAIL_ENGINE_URL=${MAIL_ENGINE_URL:-empty})"
  # Re-export computed deploy env so compose interpolation + sidecar recreate see them.
  export MAIL_ENGINE_URL MAIL_ENGINE_TOKEN ALERT_WEBHOOK_URL
  export MAIL_BOOTSTRAP_SMTP_HOST MAIL_BOOTSTRAP_SMTP_PORT MAIL_BOOTSTRAP_SMTP_FROM MAIL_BOOTSTRAP_SMTP_STARTTLS
  export EMAIL_CLASSIFY_BEARER SWG_ML_DISABLED SWG_MGMT_IP SWG_DATA_IP
else
  echo "WARN: using fallback compose argv (no runtime.env) — OBS-04/07 may fail until redeploy" >&2
fi

fix_mongo_keyfile() {
  if [[ -d config/mongo/keyfile ]]; then
    echo "WARN: config/mongo/keyfile is a directory — fixing via container"
    docker run --rm -v "${ROOT}/config/mongo:/mongo" alpine rm -rf /mongo/keyfile
  fi
  if [[ ! -f config/mongo/keyfile ]]; then
    KEY="$(openssl rand -base64 756 | tr -d '\n')"
    # F-133: key via --env-file (never docker -e KEY= on argv).
    _key_env="$(mktemp)"
    chmod 600 "${_key_env}"
    printf 'KEY=%s\n' "${KEY}" >"${_key_env}"
    docker run --rm --env-file "${_key_env}" -v "${ROOT}/config/mongo:/mongo" alpine \
      sh -c 'printf "%s" "$KEY" > /mongo/keyfile && chmod 400 /mongo/keyfile'
    rm -f "${_key_env}"
    echo "OK: mongo keyfile regenerated"
  fi
}

ensure_jwt_public() {
  if [[ ! -f config/jwt/public.pem ]] && [[ -f config/jwt/private.pem ]]; then
    openssl rsa -in config/jwt/private.pem -pubout -out config/jwt/public.pem
    chmod 644 config/jwt/public.pem
    echo "OK: config/jwt/public.pem generated"
  fi
}

wait_sidecar() {
  for _ in $(seq 1 60); do
    curl -sf --max-time 3 http://127.0.0.1:8010/health >/dev/null && return 0
    sleep 5
  done
  echo "FAIL: sidecar not healthy after 5m" >&2
  return 1
}

ensure_observability() {
  echo "==> ensure observability stack (Prometheus, Loki, Promtail)"
  $COMPOSE up -d prometheus_ha loki-init loki promtail 2>/dev/null || true
  sleep 5
}

mint_superadmin() {
  python3 scripts/identity/generate_jwt.py --sub recover --tenant_id global --roles superadmin \
    --audience swg-admin-api --private_key_path config/jwt/private.pem 2>/dev/null | tail -1
}

echo "==> recover-appliance-after-reboot"
fix_mongo_keyfile
ensure_jwt_public

if ! docker ps --format '{{.Names}}' | grep -q '^swg-project-mongo-rs-0-1$'; then
  echo "==> starting mongo-rs"
  $COMPOSE up -d mongo-rs-0 mongo-rs-1 mongo-rs-2 2>/dev/null || true
  sleep 15
fi

if ! curl -sf --max-time 2 http://127.0.0.1:8010/health >/dev/null; then
  echo "==> restarting sidecars (JWT mount refresh)"
  $COMPOSE up -d sidecar-a sidecar-b sidecar-c sidecar-d 2>/dev/null || true
  $COMPOSE restart sidecar-a sidecar-b sidecar-c sidecar-d 2>/dev/null || true
fi

wait_sidecar
ensure_observability

TOKEN="$(mint_superadmin)"
STATE="$(curl -sf -H @"$(amastan_bearer_hdr "${TOKEN}")" http://127.0.0.1:8010/admin/network/status \
  | python3 -c 'import sys,json; print(json.load(sys.stdin).get("state",""))' 2>/dev/null || true)"
if [[ "$STATE" != "CONFIGURED" ]]; then
  echo "==> network provision → CONFIGURED"
  curl -sf -X PUT http://127.0.0.1:8010/admin/network/desired \
    -H @"$(amastan_bearer_hdr "${TOKEN}")" -H "Content-Type: application/json" \
    -d '{"schema_version":1,"management":{"interface":"enp1s0","dhcp4":false,"ipv4":{"address":"192.168.122.79","prefix_length":24,"gateway":"192.168.122.1"},"dns":["192.168.122.1"]}}' >/dev/null
  curl -sf -X POST http://127.0.0.1:8010/admin/network/apply -H @"$(amastan_bearer_hdr "${TOKEN}")" >/dev/null
  sleep 5
  curl -sf -X POST http://127.0.0.1:8010/admin/network/confirm -H @"$(amastan_bearer_hdr "${TOKEN}")" >/dev/null
fi

bash scripts/appliance/ensure-pilot-lan-forward.sh 2>/dev/null || true
ADMIN="$(python3 scripts/identity/generate_jwt.py --sub recover --tenant_id global --roles admin \
  --audience swg-admin-api --private_key_path config/jwt/private.pem 2>/dev/null | tail -1)"
curl -sf -X POST http://127.0.0.1:8010/admin/blocklist/remove \
  -H @"$(amastan_bearer_hdr "${ADMIN}")" -H "Content-Type: application/json" \
  -d '{"domain":"example.com"}' >/dev/null || true
bash scripts/appliance/sync-envoy-wasm-from-sidecar.sh 2>/dev/null || bash scripts/appliance/repair-envoy-proxy.sh 2>/dev/null || true
bash scripts/appliance/lab-appliance-ensure-proxy.sh 2>/dev/null || true

# Stale Wasm L2 cache can keep example.com blocked after blocklist remove; restart edge if proxy still 403.
if ! curl -sf --max-time 10 -x http://127.0.0.1:80 http://example.com/ >/dev/null 2>&1; then
  echo "==> restarting Envoy A/B + HAProxy (clear L2 cache after example.com unblock)"
  docker restart swg-project-envoy-a-1 swg-project-envoy-b-1 swg-project-haproxy-1 2>/dev/null || true
  sleep 8
fi

./scripts/appliance/verify-appliance-health.sh
echo "recover-appliance-after-reboot: done"
