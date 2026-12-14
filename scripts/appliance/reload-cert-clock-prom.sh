#!/usr/bin/env bash
# FF-013 / FF-002: recreate prometheus_ha after alert-rules.yml change,
# restart cert-rotator (scripts bind-mounted). Not a full HA deploy.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "${ROOT}"

if [[ -f "${ROOT}/.env" ]]; then
  set -a
  # shellcheck disable=SC1091
  source "${ROOT}/.env" || true
  set +a
fi
if [[ -f "${ROOT}/config/dynamic/appliance-lan-ip.env" ]]; then
  set -a
  # shellcheck disable=SC1091
  source "${ROOT}/config/dynamic/appliance-lan-ip.env" || true
  set +a
fi
# cert-rotator status reads and changes need the token (F-003). It goes to curl through a
# 0600 header file, never on the command line, and is never printed.
: "${CERT_ROTATOR_API_TOKEN:?CERT_ROTATOR_API_TOKEN missing in .env (run scripts/ops/ensure-cert-rotator-token.sh)}"
CERT_TOKEN_HEADER="$(umask 077 && mktemp)"
trap 'rm -f "${CERT_TOKEN_HEADER}"' EXIT
printf 'X-Amastan-Cert-Token: %s\n' "${CERT_ROTATOR_API_TOKEN}" >"${CERT_TOKEN_HEADER}"
# Compose still parses sidecar env even with --no-deps; dummy only if unset.
export ADMIN_DEV_PASSWORD="${ADMIN_DEV_PASSWORD:-unused-for-prometheus-recreate}"
export ADMIN_PASSWORD_HASH="${ADMIN_PASSWORD_HASH:-unused-for-prometheus-recreate}"

HA_COMPOSE=(docker compose -p swg-project
  -f docker-compose.yml
  -f docker-compose.no-gpu.local.yml
  -f docker-compose.stabilization.yml
  -f compose/archive/docker-compose.email.yml
  -f compose/archive/docker-compose.ha-data.yml
  -f docker-compose.lab-appliance.yml
  --profile appliance --profile ha --profile ha-redundant --profile email)

echo "==> grep appliance alert-rules.yml"
grep -n -E 'CertificateExpiryWarning|CertificateExpiryCritical|swg_cert_days_to_expiry' \
  monitoring/prometheus/alert-rules.yml

if [[ "${1:-}" != "--prove-only" ]]; then
  echo "==> recreate prometheus_ha (--no-deps --no-build)"
  "${HA_COMPOSE[@]}" up -d --no-deps --no-build --force-recreate prometheus_ha
fi

echo "==> restart cert-rotator (bind-mounted /scripts)"
docker restart swg-project-cert-rotator-1

echo "==> wait prometheus + rotator health"
deadline=$((SECONDS + 90))
while true; do
  pr="$(docker inspect -f '{{if .State.Health}}{{.State.Health.Status}}{{else}}{{.State.Status}}{{end}}' swg-project-prometheus_ha-1 2>/dev/null || echo missing)"
  cr="$(docker inspect -f '{{if .State.Health}}{{.State.Health.Status}}{{else}}{{.State.Status}}{{end}}' swg-project-cert-rotator-1 2>/dev/null || echo missing)"
  echo "  prometheus_ha=${pr} cert-rotator=${cr}"
  if [[ "${pr}" == "healthy" && "${cr}" == "healthy" ]]; then
    break
  fi
  if (( SECONDS >= deadline )); then
    echo "ERROR: health wait timed out" >&2
    exit 1
  fi
  sleep 3
done

echo "==> Prom rules inside prometheus_ha container"
docker exec swg-project-prometheus_ha-1 grep -n -E 'CertificateExpiryWarning|CertificateExpiryCritical|swg_cert_days_to_expiry' /etc/prometheus/alert-rules.yml

echo "==> Prom loaded rules (API)"
curl -sf --max-time 8 "http://127.0.0.1:9090/api/v1/rules" -o /tmp/prom-rules.json
python3 - <<'PY'
import json
data=json.load(open("/tmp/prom-rules.json", encoding="utf-8"))
found={}
for group in (data.get("data") or {}).get("groups") or []:
    for rule in group.get("rules") or []:
        name=rule.get("name") or rule.get("alert")
        if name in ("CertificateExpiryWarning","CertificateExpiryCritical"):
            found[name]=rule.get("query") or rule.get("expr") or ""
print(json.dumps(found, indent=2))
assert "<= 21" in found.get("CertificateExpiryWarning",""), found
assert "<= 3" in found.get("CertificateExpiryCritical",""), found
print("OK: live Prom rules warn=21 critical=3")
PY

echo "==> rotator env clocks (warn/rotate; not a fourth clock)"
docker inspect -f '{{range .Config.Env}}{{println .}}{{end}}' swg-project-cert-rotator-1 \
  | grep -E '^(LEAF_WARN_DAYS|ROTATE_BEFORE_DAYS|LEAF_VALID_DAYS)=' | tee /tmp/rotator-cert-clocks.env || true
grep -qx 'ROTATE_BEFORE_DAYS=7' /tmp/rotator-cert-clocks.env
# LEAF_WARN_DAYS compose env may be absent on a long-lived rotator; code default is 21.

echo "==> rotator /v1/certs/status before probe"
curl -sf --max-time 5 -H "@${CERT_TOKEN_HEADER}" "http://127.0.0.1:9099/v1/certs/status" -o /tmp/cert-status-before.json
python3 - <<'PY'
import json
s=json.load(open("/tmp/cert-status-before.json", encoding="utf-8"))
rot=s.get("ca_rotation") or {}
print("ca_rotation.status=", rot.get("status"))
print("warn_days=", s.get("warn_days"), "leaf.days_left=", (s.get("leaf") or {}).get("days_left"), "health=", s.get("health"))
open("/tmp/cert-ca-was-pending","w").write("1" if rot.get("status")=="pending_confirm" else "0")
PY

staged_by_probe=0
if [[ "$(cat /tmp/cert-ca-was-pending)" != "1" ]]; then
  echo "==> stage guided CA (abort after status proof; never confirm)"
  curl -sf --max-time 30 "http://127.0.0.1:9099/v1/certs/ca/rotate/start" \
    -H 'Content-Type: application/json' \
    -H "@${CERT_TOKEN_HEADER}" \
    -d '{"common_name":"FF002 SLA Probe CA","validity_years":5,"key_size":2048}' \
    -o /tmp/cert-stage.json
  python3 - <<'PY'
import json
d=json.load(open("/tmp/cert-stage.json", encoding="utf-8"))
assert d.get("status")=="pending_confirm", d
print("staged", d.get("subject_cn"), "staged_at", d.get("staged_at"))
PY
  staged_by_probe=1
fi

echo "==> cert status JSON with timeout_no_admin_action (pending)"
curl -sf --max-time 5 -H "@${CERT_TOKEN_HEADER}" "http://127.0.0.1:9099/v1/certs/status" -o /tmp/cert-status-pending.json
python3 - <<'PY'
import json
s=json.load(open("/tmp/cert-status-pending.json", encoding="utf-8"))
rot=s.get("ca_rotation") or {}
timeout=s.get("timeout_no_admin_action") or rot.get("timeout_no_admin_action")
print(json.dumps({
    "ca_rotation.status": rot.get("status"),
    "timeout_no_admin_action": timeout,
    "warn_days": s.get("warn_days"),
    "leaf.health": (s.get("leaf") or {}).get("health"),
    "leaf.days_left": (s.get("leaf") or {}).get("days_left"),
}, indent=2))
assert rot.get("status")=="pending_confirm", rot
assert isinstance(timeout, dict), timeout
assert timeout.get("sla_hours")==24.0, timeout
assert timeout.get("exceeded") is False, timeout
assert timeout.get("elapsed_hours") is not None and float(timeout["elapsed_hours"]) < 24.0, timeout
assert timeout.get("staged_at"), timeout
print("OK: timeout_no_admin_action present on pending cert status")
PY

if [[ "${staged_by_probe}" == "1" ]]; then
  echo "==> abort probe stage (keep .ca-rotate/backup; never silent-activate)"
  python3 - <<'PY'
import json
s=json.load(open("/tmp/cert-status-before.json", encoding="utf-8"))
fp=(s.get("ca") or {}).get("fingerprint_sha256") or ""
open("/tmp/cert-live-fp-before","w").write(fp)
print("live_fp_before", fp)
PY
  backup_before=0
  if docker exec swg-project-cert-rotator-1 test -f /certs/.ca-rotate/backup/ca.key; then
    backup_before=1
  fi
  echo "backup_ca_key_before=${backup_before}"
  curl -sf --max-time 15 -X POST "http://127.0.0.1:9099/v1/certs/ca/rotate/abort" \
    -H 'Content-Type: application/json' -d '{}' \
    -H "@${CERT_TOKEN_HEADER}" \
    -o /tmp/cert-abort.json
  python3 - <<'PY'
import json
d=json.load(open("/tmp/cert-abort.json", encoding="utf-8"))
assert d.get("status")=="idle", d
assert d.get("aborted") is True, d
print("abort", d)
PY
  curl -sf --max-time 5 -H "@${CERT_TOKEN_HEADER}" "http://127.0.0.1:9099/v1/certs/status" -o /tmp/cert-status-after.json
  python3 - <<'PY'
import json
before=open("/tmp/cert-live-fp-before", encoding="utf-8").read().strip()
s=json.load(open("/tmp/cert-status-after.json", encoding="utf-8"))
rot=s.get("ca_rotation") or {}
after=(s.get("ca") or {}).get("fingerprint_sha256") or ""
print("after abort ca_rotation.status=", rot.get("status"), "timeout=", s.get("timeout_no_admin_action"))
print("live_fp_after", after)
assert rot.get("status") in ("idle","unknown","activated"), rot
assert "timeout_no_admin_action" not in s, s.get("timeout_no_admin_action")
assert before and after == before, (before, after)
print("OK: probe stage aborted; live CA fingerprint unchanged")
PY
  if [[ "${backup_before}" == "1" ]]; then
    docker exec swg-project-cert-rotator-1 test -f /certs/.ca-rotate/backup/ca.key \
      || { echo "FAIL: abort deleted .ca-rotate/backup/ca.key"; exit 1; }
    echo "OK: backup/ca.key still present after abort"
  fi
fi

echo "OK: reload-cert-clock-prom done"
