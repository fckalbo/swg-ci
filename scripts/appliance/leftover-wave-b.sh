#!/usr/bin/env bash
# Wave B live: audit repair + UI/Grafana proof.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "${ROOT}"
chmod +x scripts/ops/repair-audit-chain.sh scripts/appliance/prove-leftover-ui.sh
echo "==> docker admin-ui / grafana"
docker ps --filter name=admin-ui --filter name=grafana_ha --format '{{.Names}} {{.Status}} {{.Ports}}'
echo "==> audit dry-run"
./scripts/ops/repair-audit-chain.sh --dry-run
echo "==> audit apply"
./scripts/ops/repair-audit-chain.sh
echo "==> UI proof"
./scripts/appliance/prove-leftover-ui.sh
