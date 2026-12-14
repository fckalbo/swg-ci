#!/usr/bin/env bash
# Wave E proof: nested git gone; env example only; no live token in tree.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "${ROOT}"
if [[ -e website/.git ]]; then
  echo "FAIL: website/.git still present" >&2
  exit 1
fi
echo "FACT website_nested_git absent"
if grep -R --include='*.env' -nE 'AMASTAN_AGENT_TOKEN=.' website/ 2>/dev/null | grep -v 'TOKEN=$' | grep -v example; then
  echo "FAIL: non-empty AMASTAN_AGENT_TOKEN in website env" >&2
  exit 1
fi
echo "FACT lab-agent.env token empty"
grep -n website/.git .gitignore || true
echo "PASS leftover website (operator must rotate Cloudflare Pages/Workers AMASTAN_AGENT_TOKEN)"
