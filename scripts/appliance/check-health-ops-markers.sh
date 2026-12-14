#!/usr/bin/env bash
set -euo pipefail
docker exec swg-project-sidecar-a-1 grep -q '_append_optional_sensor_components' /app/app/metrics_api.py
docker exec swg-project-sidecar-a-1 grep -q 'grafana' /app/app/metrics_api.py
echo OK markers in live /app/app/metrics_api.py
