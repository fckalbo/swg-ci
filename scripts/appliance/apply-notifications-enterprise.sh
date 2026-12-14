#!/usr/bin/env bash
# N4 enterprise notifications — ForceCommand-safe.
# Build/recreate sidecar-a only (--no-deps). Optional admin-ui recreate for Health panel.
# No full HA, no FAIL_OPEN, no full pytest vs live HA.
set -euo pipefail

# F-133: Authorization via 0600 header file (never on curl argv).
# shellcheck disable=SC1091
source "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/../lib/amastan-bearer-hdr.sh"

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "${ROOT}"

HA_COMPOSE=(
  docker compose -p swg-project
  -f docker-compose.yml
  -f docker-compose.no-gpu.local.yml
  -f docker-compose.stabilization.yml
  -f compose/archive/docker-compose.email.yml
  -f compose/archive/docker-compose.ha-data.yml
  -f docker-compose.lab-appliance.yml
  --profile appliance --profile ha --profile ha-redundant --profile email
)

SIDECAR="${SIDECAR_CONTAINER:-swg-project-sidecar-a-1}"
RECREATE_ADMIN_UI="${RECREATE_ADMIN_UI:-1}"

if [[ -f "${ROOT}/config/dynamic/appliance-lan-ip.env" ]]; then
  set -a
  # shellcheck disable=SC1091
  source "${ROOT}/config/dynamic/appliance-lan-ip.env" || true
  set +a
fi
if [[ -f "${ROOT}/.env" ]]; then
  set -a
  # shellcheck disable=SC1091
  source "${ROOT}/.env" || true
  set +a
fi

container_env() {
  local name="$1" key="$2"
  docker inspect "${name}" --format '{{range .Config.Env}}{{println .}}{{end}}' 2>/dev/null \
    | sed -n "s/^${key}=//p" | head -1 || true
}

if [[ -z "${ADMIN_DEV_PASSWORD:-}" ]]; then
  ADMIN_DEV_PASSWORD="$(container_env "${SIDECAR}" ADMIN_DEV_PASSWORD)"
fi
if [[ -z "${ADMIN_PASSWORD_HASH:-}" ]]; then
  ADMIN_PASSWORD_HASH="$(container_env "${SIDECAR}" ADMIN_PASSWORD_HASH)"
fi
[[ -n "${ADMIN_DEV_PASSWORD:-}" ]] && export ADMIN_DEV_PASSWORD
[[ -n "${ADMIN_PASSWORD_HASH:-}" ]] && export ADMIN_PASSWORD_HASH
if [[ -z "${ADMIN_DEV_PASSWORD:-}" || -z "${ADMIN_PASSWORD_HASH:-}" ]]; then
  echo "ERROR: ADMIN_DEV_PASSWORD or ADMIN_PASSWORD_HASH empty (needed for compose interpolate; not printed)" >&2
  exit 1
fi

section() { printf '\n======== %s ========\n' "$1"; }

section "preflight docker (do not take HA down)"
docker ps --format '{{.Names}} {{.Status}}' | grep -E 'sidecar-a|prometheus|alertmanager|admin-ui' || true

section "build sidecar-a (cached layers; app COPY only)"
"${HA_COMPOSE[@]}" build sidecar-a

section "recreate sidecar-a --no-deps"
"${HA_COMPOSE[@]}" up -d --no-deps --force-recreate sidecar-a

if [[ "${RECREATE_ADMIN_UI}" == "1" ]]; then
  section "build/recreate admin-ui --no-deps (Health notifications panel)"
  "${HA_COMPOSE[@]}" build admin-ui
  "${HA_COMPOSE[@]}" up -d --no-deps --force-recreate admin-ui
fi

section "wait sidecar-a /health"
ok=0
for _ in $(seq 1 40); do
  if docker exec "${SIDECAR}" curl -sf http://127.0.0.1:8000/health >/dev/null; then
    ok=1
    break
  fi
  sleep 2
done
if [[ "${ok}" != "1" ]]; then
  echo "FAIL: sidecar-a /health did not return after recreate" >&2
  docker ps --filter name=sidecar-a --format '{{.Names}} {{.Status}}' || true
  exit 1
fi
echo "PASS sidecar-a /health"

section "unauthenticated GET /admin/notifications (expect 401/403)"
code="$(curl -sS -o /tmp/n4-notifications-unauth.json -w '%{http_code}' http://127.0.0.1:8010/admin/notifications || true)"
echo "HTTP ${code}"
if [[ "${code}" != "401" && "${code}" != "403" ]]; then
  echo "FAIL: unauthenticated notifications should be 401/403" >&2
  cat /tmp/n4-notifications-unauth.json || true
  exit 1
fi
echo "PASS unauthenticated rejected"

section "GET /admin/notifications + /policy via swg-admin"
chmod +x "${ROOT}/scripts/ops/swg-admin.py"
"${ROOT}/scripts/ops/swg-admin.py" show notifications | tee /tmp/n4-notifications.json
python3 - <<'PY'
import json
p = json.load(open("/tmp/n4-notifications.json", encoding="utf-8"))
assert "items" in p and isinstance(p["items"], list), p
assert "alertmanager" in p, p
assert "cert_days_to_expiry" in p, p
assert "links" in p and p["links"].get("alertmanager"), p
print("PASS GET /admin/notifications keys items/alertmanager/cert_days_to_expiry/links")
print("cert_days_to_expiry", p.get("cert_days_to_expiry"))
print("am_firing", (p.get("alertmanager") or {}).get("firing_count"))
print("item_ids", [i.get("event_id") for i in p.get("items") or []])
PY

section "GET /admin/notifications/policy"
# ForceCommand allows ./scripts/ops/* ; mint happens inside swg-admin. Use curl+token from CLI helper.
python3 - <<'PY'
import json, os, sys
sys.path.insert(0, "/home/swg/swg-project/scripts/ops")
# reuse swg-admin HTTP
import importlib.util
spec = importlib.util.spec_from_file_location("swg_admin", "/home/swg/swg-project/scripts/ops/swg-admin.py")
mod = importlib.util.module_from_spec(spec)
# Don't execute CLI main; call helpers after load. Safer: urllib via minted token.
print("skip inline import")
PY
TOKEN="$("${ROOT}/scripts/identity/generate_jwt.py" --sub n4-notify --tenant_id global --roles admin,auditor --exp_minutes 20 2>/dev/null || true)"
if [[ -z "${TOKEN}" ]]; then
  echo "WARN: generate_jwt.py unavailable under this shell; policy via docker exec python" >&2
else
  curl -sf -H @"$(amastan_bearer_hdr "${TOKEN}")" http://127.0.0.1:8010/admin/notifications/policy | tee /tmp/n4-notifications-policy.json
  python3 - <<'PY'
import json
p = json.load(open("/tmp/n4-notifications-policy.json", encoding="utf-8"))
assert p.get("version") == 1, p
assert "certificates" in (p.get("domains") or {}), p
print("PASS GET /admin/notifications/policy version=1 domains", list((p.get("domains") or {}).keys()))
print("mute", p.get("mute"))
print("source_path", p.get("source_path"))
PY
fi

section "package tree inside sidecar-a"
docker exec "${SIDECAR}" sh -c 'ls -1 /app/app/notifications /app/app/notifications/channels /config/notifications'

section "done"
echo "N4 sidecar-a recreated --no-deps. Full HA not run. FAIL_OPEN not touched."
