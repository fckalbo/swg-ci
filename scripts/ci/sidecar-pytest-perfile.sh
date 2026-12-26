#!/usr/bin/env bash
# Run sidecar pytest files one process at a time (isolation when the monolith hangs/OOMs).
# Usage:
#   scripts/ci/sidecar-pytest-perfile.sh                 # all sidecar/tests/test_*.py
#   scripts/ci/sidecar-pytest-perfile.sh path/to/test_a.py …
#   SIDECAR_PYTEST_PERFILE_MAX=5 scripts/ci/sidecar-pytest-perfile.sh   # first N only
# Env:
#   PYTHONPATH — usually repo root
#   PYTHON — python binary (default: python then python3)
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "${ROOT}"

# Clear pytest.ini addopts (global --cov-fail-under) so single-file runs are contract/isolation
# gates, not coverage gates. Merge-gate coverage stays on the full sidecar-pytest job.
EXTRA=(-q -m "not integration" -o addopts= --strict-markers)

if [[ "$#" -gt 0 ]]; then
  files=("$@")
else
  mapfile -t files < <(find sidecar/tests -maxdepth 1 -type f -name 'test_*.py' | sort)
fi

if [[ -n "${SIDECAR_PYTEST_PERFILE_MAX:-}" ]]; then
  files=( "${files[@]:0:${SIDECAR_PYTEST_PERFILE_MAX}}" )
fi

if [[ "${#files[@]}" -eq 0 ]]; then
  echo "No test files to run" >&2
  exit 1
fi

PY="${PYTHON:-}"
if [[ -z "${PY}" ]]; then
  if command -v python >/dev/null 2>&1; then
    PY=python
  else
    PY=python3
  fi
fi

failed=0
passed=0
for f in "${files[@]}"; do
  echo "==> ${f}"
  if "${PY}" -m pytest "${f}" "${EXTRA[@]}"; then
    passed=$((passed + 1))
  else
    echo "FAIL: ${f}" >&2
    failed=$((failed + 1))
  fi
done

echo "per-file summary: passed=${passed} failed=${failed} total=${#files[@]}"
[[ "${failed}" -eq 0 ]]
