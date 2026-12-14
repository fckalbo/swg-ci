#!/usr/bin/env bash
set -euo pipefail
docker exec swg-project-sidecar-a-1 sh -c '
f=/app/app/policy/service.py
echo FILE=$f
grep -n "host_matches_saas_rbi\|saas_rbi_host\|connect_tunnel\|DLP_SAAS\|method == \"CONNECT\"" "$f" | head -50
echo "==> has saas?"
grep -c host_matches_saas_rbi "$f" || true
wc -l "$f"
'
