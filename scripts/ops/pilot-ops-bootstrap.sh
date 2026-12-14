#!/usr/bin/env bash
# One-shot pilot prep: .env, Loki perms, optional client PAC/CA on this host.
set -euo pipefail

if [[ "${SWG_SEALED_IMAGE:-}" == "1" || "${SWG_SEALED_IMAGE:-}" == "true" ]]; then
  echo "ERROR: pilot-ops-bootstrap.sh is lab-only (refuses SWG_SEALED_IMAGE=1)" >&2
  exit 1
fi

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT"

section() { printf '\n==> %s\n' "$1"; }

section "Pilot .env"
if [[ ! -f .env ]]; then
  cp .env.example .env
  # Local lab defaults (override APPEAL_BASE_URL for public HTTPS gateway in prod).
  grafana_pw="$(openssl rand -base64 24 | tr -d '\n')"
  sed -i \
    -e "s|^GF_SECURITY_ADMIN_PASSWORD=.*|GF_SECURITY_ADMIN_PASSWORD=${grafana_pw}|" \
    .env
  # F-169: never write a loopback APPEAL_BASE_URL; leave unset so the data address is used.
  if grep -q '^APPEAL_BASE_URL=.*127\.0\.0\.1' .env || grep -q '^APPEAL_BASE_URL=.*localhost' .env; then
    sed -i -e '/^APPEAL_BASE_URL=/d' .env
  fi
  echo "Created .env from .env.example (local pilot values; APPEAL_BASE_URL left for data address)."
else
  echo ".env already exists — not overwriting."
  if grep -q '^APPEAL_BASE_URL=.*127\.0\.0\.1' .env || grep -q '^APPEAL_BASE_URL=.*localhost' .env; then
    echo "NOTE: .env APPEAL_BASE_URL is loopback; remove it so the data address is used."
  fi
fi

section "Loki volume permissions"
bash "$ROOT/scripts/ops/fix-loki-volume-perms.sh"

if [[ "${SETUP_PILOT_CLIENT:-0}" == "1" ]]; then
  section "Pilot client PAC + CA (this workstation)"
  bash "$ROOT/scripts/pilot/setup-pilot-client.sh"
else
  echo "Skip client PAC/CA (set SETUP_PILOT_CLIENT=1 to install on this host)."
fi

section "Pilot ops bootstrap complete"
cat <<'EOF'
Next:
  make stack-ha          # single Mongo/Redis (dev)
  make stack-ha-data     # redundant data plane (prod HA)
  make p0-gate           # live verification when stack is healthy

Set SLACK_WEBHOOK_URL in .env then: ./scripts/runtime/render-alertmanager-config.sh && docker restart swg-project-alertmanager-1
EOF
