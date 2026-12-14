#!/usr/bin/env bash
# Record git SHA + running container image IDs after deploy (Phase 5.2).
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT"

STAMP="${STAMP:-$(date +%Y%m%d-%H%M%S)}"
OUT_DIR="${OUT_DIR:-$ROOT/benchmark-results/deploy-manifests}"
mkdir -p "$OUT_DIR"

SHA="$(git rev-parse HEAD 2>/dev/null || echo unknown)"
SHORT="$(git rev-parse --short HEAD 2>/dev/null || echo unknown)"
MANIFEST="$OUT_DIR/deploy-${STAMP}.json"
LATEST="$ROOT/benchmark-results/last-deploy.json"
SHA_FILE="$ROOT/benchmark-results/last-deploy.sha"

SWG_SKU_OVERLAY="${SWG_SKU_OVERLAY:-50}"
HA_COMPOSE="${HA_COMPOSE:-docker compose -p swg-project -f docker-compose.yml -f docker-compose.no-gpu.local.yml -f docker-compose.lab-appliance.yml -f docker-compose.stabilization.yml -f compose/archive/docker-compose.email.yml -f compose/archive/docker-compose.ha-data.yml -f compose/sku/docker-compose.sku-${SWG_SKU_OVERLAY:-50}.yml --profile appliance --profile ha --profile ha-redundant --profile email}"

SERVICES=(
  sidecar-a sidecar-b sidecar-c sidecar-d
  envoy-a envoy-b haproxy
  redis-master triton mongo-rs-0
)

{
  echo "{"
  echo "  \"recorded_at\": \"$(date -u +%Y-%m-%dT%H:%M:%SZ)\","
  echo "  \"git_sha\": \"${SHA}\","
  echo "  \"git_sha_short\": \"${SHORT}\","
  echo "  \"images\": {"
  first=1
  for svc in "${SERVICES[@]}"; do
    cname="swg-project-${svc}-1"
    if ! docker inspect "$cname" >/dev/null 2>&1; then
      continue
    fi
    img_id="$(docker inspect -f '{{.Image}}' "$cname" 2>/dev/null || echo unknown)"
    img_name="$(docker inspect -f '{{.Config.Image}}' "$cname" 2>/dev/null || echo unknown)"
    digest="$(docker inspect -f '{{index .RepoDigests 0}}' "$cname" 2>/dev/null || true)"
    if [[ -z "$digest" ]]; then
      digest="$(docker image inspect "$img_id" --format '{{index .RepoDigests 0}}' 2>/dev/null || echo "$img_id")"
    fi
    [[ "$first" -eq 1 ]] || echo ","
    first=0
    printf '    "%s": {"container": "%s", "image": "%s", "digest_or_id": "%s"}' \
      "$svc" "$cname" "$img_name" "$digest"
  done
  echo
  echo "  }"
  echo "}"
} >"$MANIFEST"

cp "$MANIFEST" "$LATEST"
echo "$SHA" >"$SHA_FILE"

echo "==> deploy manifest → $MANIFEST"
echo "git_sha=$SHORT"
while IFS= read -r line; do
  echo "$line"
done < <(python3 - <<'PY' "$MANIFEST"
import json, sys
data = json.load(open(sys.argv[1]))
for svc, meta in sorted(data.get("images", {}).items()):
    print(f"  {svc}: {meta.get('digest_or_id', '?')}")
PY
)
