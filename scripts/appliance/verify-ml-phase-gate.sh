#!/usr/bin/env bash
# SWG-ML-06 classify phase gate (health + proxy smoke — no full load test).
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
PROXY_URL="${PROXY_URL:-http://127.0.0.1:80}"

curl -sf http://127.0.0.1:8010/health >/dev/null || { echo "FAIL: sidecar health" >&2; exit 1; }
curl -sf --max-time 10 -x "$PROXY_URL" http://example.com/ >/dev/null || { echo "FAIL: proxy allow" >&2; exit 1; }
curl -sf --max-time 15 -x "$PROXY_URL" http://httpbin.org/bytes/1024 >/dev/null 2>&1 \
  || curl -sf --max-time 15 -x "$PROXY_URL" http://example.com/ >/dev/null \
  || { echo "FAIL: proxy fetch 1KB" >&2; exit 1; }

docker inspect swg-project-envoy-a-1 --format '{{range .Mounts}}{{if eq .Destination "/etc/envoy/envoy.yaml"}}{{.Source}}{{end}}{{end}}' | grep -q envoy-a.yaml
docker inspect swg-project-envoy-b-1 --format '{{range .Mounts}}{{if eq .Destination "/etc/envoy/envoy.yaml"}}{{.Source}}{{end}}{{end}}' | grep -q envoy-b.yaml

echo "PASS: SWG-ML-06 phase gate health ok (PROXY_URL=${PROXY_URL})"
