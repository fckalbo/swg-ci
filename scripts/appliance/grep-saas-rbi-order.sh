#!/usr/bin/env bash
set -euo pipefail
f=/home/swg/swg-project/sidecar/app/policy/service.py
echo "==> line numbers on appliance"
grep -n 'host_matches_saas_rbi\|method == "CONNECT"\|connect_tunnel\|saas_rbi_host' "$f" | head -40
echo "==> running container image code (copied?)"
# sidecar may mount source
docker inspect swg-project-sidecar-a-1 --format '{{range .Mounts}}{{.Source}} -> {{.Destination}}{{println}}{{end}}' | head -40
