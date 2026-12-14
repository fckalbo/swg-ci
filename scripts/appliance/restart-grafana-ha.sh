#!/usr/bin/env bash
# ForceCommand-safe: restart HA Grafana so provisioned dashboards remount.
set -euo pipefail
NAME="${GRAFANA_CONTAINER:-swg-project-grafana_ha-1}"
echo "==> restart $NAME"
docker restart "$NAME"
echo "restart-grafana-ha: done"
