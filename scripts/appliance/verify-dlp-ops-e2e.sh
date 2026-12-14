#!/usr/bin/env bash
# ForceCommand-safe: Wave Ops+E2E smoke (SIEM enrich + Grafana dash file + allowlist).
set -euo pipefail
SIDECAR="${SIDECAR_CONTAINER:-swg-project-sidecar-a-1}"
GRAFANA="${GRAFANA_CONTAINER:-swg-project-grafana_ha-1}"

echo "==> SIEM DLP details enrich"
docker exec -i "$SIDECAR" python - <<'PY'
from datetime import UTC, datetime
from bson import ObjectId
from app.workers.siem_forwarder import siem_event_from_dlp

ev = siem_event_from_dlp(
    {
        "_id": ObjectId(),
        "timestamp": datetime.now(UTC),
        "tenant_id": "t",
        "user_id": "u",
        "channel": "web",
        "verdict": "BLOCK",
        "match_count": 1,
        "correlation_id": "c1",
        "scan_path": "tap_stream",
        "evidence_uri": "s3://b/k",
        "risk_action": "alert",
    }
)
assert ev is not None
d = ev["details"]
assert d["evidence_uri"] == "s3://b/k"
assert d["correlation_id"] == "c1"
assert d["scan_path"] == "tap_stream"
assert "schema_version" in ev
print("PASS siem_event_from_dlp enrich")
PY

echo "==> Grafana provisioned DLP dashboard file"
docker exec "$GRAFANA" ls /var/lib/grafana/dashboards/dlp_performance_dashboard.json
docker exec "$GRAFANA" grep -q '"uid": "swg-dlp-performance"' /var/lib/grafana/dashboards/dlp_performance_dashboard.json
docker exec "$GRAFANA" grep -q '"uid": "prometheus"' /var/lib/grafana/dashboards/dlp_performance_dashboard.json
echo "PASS grafana dlp dashboard file + prometheus uid"

echo "==> allowlist contains DLP services"
docker exec -i "$SIDECAR" python - <<'PY'
from app import config
assert "swg-dlp-worker" in config.LOG_SERVICE_ALLOWLIST
assert "swg-dlp-engine" in config.LOG_SERVICE_ALLOWLIST
print("PASS LOG_SERVICE_ALLOWLIST dlp services")
PY

echo "verify-dlp-ops-e2e: done"
