#!/usr/bin/env bash
# One command for CTO/local: fixture env, docker compose config, pytest locks.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "${ROOT}"

# shellcheck disable=SC1091
source "${ROOT}/scripts/ci/lib-run-capped.sh"
# shellcheck source=scripts/ci/ensure-compose-secret-stubs.sh
source "${ROOT}/scripts/ci/ensure-compose-secret-stubs.sh"

if ! command -v docker >/dev/null 2>&1; then
  echo "ERROR: docker CLI required for compose lock tests" >&2
  exit 2
fi

PACK="${PACK:-lite}"
FIXTURE_ENV="${ROOT}/config/fixtures/compose-locks.env"
[[ -f "${FIXTURE_ENV}" ]] || { echo "ERROR: missing ${FIXTURE_ENV}" >&2; exit 1; }

GOB_TMP="$(mktemp -d)"
cleanup() { rm -rf "${GOB_TMP}"; }
trap cleanup EXIT

chmod +x scripts/goblin/render-appliance-env.sh
chmod +x scripts/appliance/deploy-appliance.sh scripts/appliance/lib-modules.sh scripts/appliance/lib-runtime-env.sh

export GOBLIN_COMPOSE_LOCKS_JSON="${GOB_TMP}/merged-config-${PACK}.json"
export GOBLIN_APPLIANCE_ENV="${GOB_TMP}/appliance.env"

run_capped "compose locks render+config" python3 - "${PACK}" "${GOB_TMP}" <<'PY'
import json
import os
import sys
from pathlib import Path

ROOT = Path.cwd()
pack, gob_tmp = sys.argv[1], Path(sys.argv[2])

sys.path.insert(0, str(ROOT / "scripts/goblin"))
from compose_config_test import (
    build_compose_test_env,
    deploy_print_compose_argv,
    merged_pack_config,
    render_goblin_fixture_dir,
    run_compose_config,
)

fixture_dir = render_goblin_fixture_dir(gob_tmp)
env = build_compose_test_env(fixture_dir=fixture_dir)
os.environ["GOBLIN_APPLIANCE_ENV"] = str(fixture_dir / "appliance.env")
os.environ["GOBLIN_ENV_FILE"] = str(fixture_dir / "appliance.env")

cases = [
    (f"{pack} pack defaults", deploy_print_compose_argv(layout="lite", pack=pack)),
    ("lite + modules none", deploy_print_compose_argv(layout="lite", modules="none")),
    ("ha layout defaults", deploy_print_compose_argv(layout="ha")),
]
for label, argv in cases:
    print(f"==> compose config: {label}")
    run_compose_config(argv, env)

merged = merged_pack_config(pack, env)
out = Path(os.environ["GOBLIN_COMPOSE_LOCKS_JSON"])
out.write_text(json.dumps(merged), encoding="utf-8")
gob = [k for k in merged.get("services", {}) if k.startswith("goblin-")]
print(f"OK: wrote {out} ({len(merged.get('services', {}))} services, goblin={len(gob)})")
PY

echo "==> pytest compose locks"
run_capped "compose locks pytest" python3 -m pytest tests/scripts/test_goblin_compose_locks.py -q -o addopts=

echo "OK: test-compose-locks.sh (pack=${PACK})"