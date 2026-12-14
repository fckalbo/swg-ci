#!/usr/bin/env bash
# FB-B-001: drop nested website/.git from the product tree (keep lab-agent.env.example).
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
if [[ -e "${ROOT}/website/.git" ]]; then
  rm -rf "${ROOT}/website/.git"
  echo "removed ${ROOT}/website/.git"
else
  echo "OK: no nested website/.git"
fi
