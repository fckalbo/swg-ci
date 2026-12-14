#!/usr/bin/env bash
# ForceCommand-safe: live /ready + system-health ids + Admin UI markers.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "${ROOT}"
ok() { printf '  OK  %s\n' "$1"; }
die() { printf '  FAIL %s\n' "$1"; exit 1; }

curl -sf -o /dev/null http://127.0.0.1:8010/ready || die "/ready"
ok "/ready"

echo "==> system-health via swg-admin"
python3 scripts/ops/swg-admin.py show system-health > /tmp/operator-ux-system-health.json \
  || die "swg-admin show system-health"
python3 - <<'PY' || die "system-health assert"
import json
d=json.load(open("/tmp/operator-ux-system-health.json"))
# CLI may wrap under key
if "components" not in d and isinstance(d.get("system_health"), dict):
    d=d["system_health"]
ids={c["id"] for c in d.get("components") or []}
need={"grafana","alertmanager","clamav","blocky","opa","pomerium","dlp_worker","dlp_engine","rspamd","urlvet"}
missing=sorted(need-ids)
assert not missing, (missing, sorted(ids)[:40])
by={c["id"]:c for c in d["components"]}
assert by["clamav"]["status"] in ("healthy","unhealthy","not_configured"), by["clamav"]
assert by["blocky"]["status"] in ("healthy","unhealthy","not_configured"), by["blocky"]
blk_detail = by["blocky"].get("detail") or ""
if by["blocky"]["status"] == "not_configured":
    assert "Policies blocklist" in blk_detail, blk_detail
print("edge_ready", d.get("edge_ready"), "n", len(ids))
print("grafana", by["grafana"]["status"], "group", by["grafana"].get("group"))
print("alertmanager", by["alertmanager"]["status"])
print("clamav", by["clamav"]["status"], "blocky", by["blocky"]["status"])
print("dlp_engine", by["dlp_engine"]["status"], "rspamd", by["rspamd"]["status"])
PY
ok "system-health has Grafana/AM + optional sensors"

docker exec swg-project-admin-ui-1 sh -c "grep -Rq 'agent-install-wizard' /usr/share/nginx/html/assets" \
  || die "Admin UI missing wizard marker"
docker exec swg-project-admin-ui-1 sh -c "grep -RqE 'notConfigured|groupSensors' /usr/share/nginx/html/assets" \
  || die "Admin UI missing Health group markers"
ok "Admin UI dist markers"

docker exec swg-project-sidecar-a-1 grep -q '_append_optional_sensor_components' /app/app/metrics_api.py \
  || die "live metrics_api missing helper"
ok "live sidecar metrics_api"

# Policy/DNS honesty markers in repo (served UI has Policies chunk)
docker exec swg-project-admin-ui-1 sh -c "grep -Rq 'policy-blocklist-vs-dns\|Policies blocklist\|blocklistDnsCrossLink\|policiesCrossLink' /usr/share/nginx/html/assets" \
  || die "Policy≠DNS honesty missing from UI bundle"
ok "Policy≠Blocky honesty in UI bundle"

echo "PASS verify-operator-ux-live"
