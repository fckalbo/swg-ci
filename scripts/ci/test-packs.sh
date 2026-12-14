#!/usr/bin/env bash
# Single entry for L1 free-pack verification (Docker required — no skips).
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "${ROOT}"

# shellcheck disable=SC1091
source "${ROOT}/scripts/ci/lib-run-capped.sh"
# shellcheck source=scripts/ci/ensure-compose-secret-stubs.sh
source "${ROOT}/scripts/ci/ensure-compose-secret-stubs.sh"

if ! command -v docker >/dev/null 2>&1; then
  echo "ERROR: docker required" >&2
  exit 2
fi

PASS=0
FAIL=0

# W3-P: packs/image runs must not leave tmp*_default Docker networks behind.
cleanup_tmp_nets() {
  bash "${ROOT}/scripts/ci/cleanup-tmp-compose-networks.sh" || true
}
trap cleanup_tmp_nets EXIT


run_part() {
  local name="$1"
  shift
  echo ""
  echo "======== ${name} ========"
  if run_capped "${name}" "$@"; then
    echo "PASS: ${name}"
    PASS=$((PASS + 1))
  else
    echo "FAIL: ${name}" >&2
    FAIL=$((FAIL + 1))
  fi
}

run_part "lib-run-capped self-test" bash scripts/ci/test-lib-run-capped.sh

run_part "compose YAML parse" bash scripts/ci/test-compose-yaml.sh
run_part "SKU env files bash-sourceable" bash scripts/ci/test-sku-env-sourceable.sh

run_part "gateway-reserve.json drift check" python3 scripts/goblin/gateway_reserve_gen.py --check

run_part "pack pytest" python3 -m pytest tests/scripts/test_pack_layouts.py tests/scripts/test_gateway_reserve_json.py -q -o addopts= --tb=short

# Appliance compose invariants (bind sources, edition licence/AI, Goblin overlays) and
# the image build tests. Until now local CI ran none of tests/productization.
run_part "compose bind sources + edition invariants" bash tests/productization/test_compose_bind_sources.sh
# Some image tests refuse to run with a repo .env (correctly: the appliance must not
# depend on one); the CI harness writes one for the compose suite, so set it aside.
dotenv_hold=""
if [[ -e .env ]]; then dotenv_hold=$(mktemp .env.ci-hold.XXXXXX); mv .env "$dotenv_hold"; fi
for t in tests/productization/image/test_*.sh; do
  # Runs a full stack-prepare in containers (> 10 min under load); every image test
  # runs the real stack-prepare, so it stays a manual check here.
  [[ $(basename "$t") == test_amastan_stack_prepare.sh ]] && continue
  RUN_CAPPED_TIMEOUT_SEC=600 run_part "image: $(basename "$t" .sh)" bash "$t"
done
if [[ -n $dotenv_hold ]]; then mv "$dotenv_hold" .env; fi

# HTTPS inspection end to end: real Envoy template + Wasm + amastan-tls-bump image.
run_part "HTTPS inspection e2e" bash tests/productization/tls-inspection-e2e/run.sh

PACK_UNDER_TEST="${PACK:-lite}"
run_part "goblin compose locks (pack=${PACK_UNDER_TEST})" env PACK="${PACK_UNDER_TEST}" bash scripts/goblin/test-compose-locks.sh

run_part "goblin compose locks (pack=community)" env PACK=community bash scripts/goblin/test-compose-locks.sh

echo ""
echo "======== summary ========"
echo "PASS parts: ${PASS}"
echo "FAIL parts: ${FAIL}"
if [[ "${FAIL}" -ne 0 ]]; then
  exit 1
fi
echo "OK: test-packs.sh"