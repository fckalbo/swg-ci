#!/usr/bin/env bash
# Community render must not include minio/milvus/etcd (mod-ai off on lite SKU).
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
# shellcheck source=scripts/release/lib-community-compose.sh
source "$REPO_ROOT/scripts/release/lib-community-compose.sh"

if ! command -v docker >/dev/null 2>&1; then
  if [[ ${AMASTAN_REQUIRE_LIVE:-} == 1 ]]; then
    printf 'test_community_export_no_ml_data_plane: FAIL: AMASTAN_REQUIRE_LIVE=1 but docker is missing\n' >&2
    exit 1
  fi
  printf 'test_community_export_no_ml_data_plane: SKIP (no docker)\n'
  exit 0
fi

# shellcheck source=scripts/release/lib-export-compose-env.sh
source "$REPO_ROOT/scripts/release/lib-export-compose-env.sh"
GIT_REF=$(git -C "$REPO_ROOT" rev-parse HEAD 2>/dev/null || echo local-dev)
amastan_export_compose_env_begin "$REPO_ROOT" "$GIT_REF"
trap 'amastan_export_compose_env_cleanup' EXIT

cmd=$(amastan_community_compose_argv)
wrapped=$(amastan_export_compose_cmd "$cmd")
# shellcheck disable=SC2086
# Same directory as export-images.sh (the staged copy), not the checkout.
json=$(cd "$(amastan_export_compose_cwd)" && eval "$wrapped config --format json")

JSON_COMPOSE_CONFIG="$json" python3 - <<'PY'
import json, os, sys
doc = json.loads(os.environ["JSON_COMPOSE_CONFIG"])
services = set((doc.get("services") or {}).keys())
forb = {"milvus", "etcd"}
found = sorted(services & forb)
if found:
    print("unexpected ML data-plane services in Community render:", found, file=sys.stderr)
    sys.exit(1)
PY

out=$("$REPO_ROOT/scripts/release/export-images.sh" --print 2>&1)
for bad in milvus etcd; do
  if printf '%s\n' "$out" | grep -qiE "^${bad}[[:space:]]|^catalog[[:space:]].*${bad}"; then
    printf 'test_community_export_no_ml_data_plane: export --print mentions %s\n' "$bad" >&2
    exit 1
  fi
done

printf 'test_community_export_no_ml_data_plane: OK\n'