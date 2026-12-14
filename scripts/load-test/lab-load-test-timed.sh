#!/usr/bin/env bash
# Mixed load test with per-request timing + component CPU/Envoy profiling.
#
#   ./scripts/load-test/lab-load-test-timed.sh
#   USER_LEVELS="50 100" DURATION=60 ./scripts/load-test/lab-load-test-timed.sh
set -euo pipefail
# W4-A06: export EXPECT_BLOCKS=1 to count 403 as expected-deny in mixed child.

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
export RECORD_REQUESTS=1
export COMPONENT_PROFILE=1
export USER_LEVELS="${USER_LEVELS:-50 100 200}"
export DURATION="${DURATION:-60}"
export OUT_DIR="${OUT_DIR:-${ROOT}/benchmark-results/lab-timed-$(date +%Y%m%d-%H%M%S)}"

exec "${ROOT}/scripts/load-test/lab-load-test-mixed.sh"
