#!/usr/bin/env bash
# Stage product honesty + Tools hops. No certs, minted listeners, venvs, qcow2, website.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "${ROOT}"

git add -u

git restore --staged -- \
  certs \
  config/dynamic/listeners.yaml \
  2>/dev/null || true

git add -- \
  admin-ui/src \
  admin-ui/Dockerfile.prod \
  admin-ui/nginx.prod.conf \
  sidecar/app \
  sidecar/tests \
  sidecar/Dockerfile \
  host-agent \
  scripts/appliance \
  scripts/ops \
  scripts/identity \
  scripts/runtime \
  scripts/pilot \
  docs \
  docker-compose.lab-appliance.yml \
  docker-compose.yml \
  Makefile \
  .gitignore \
  AGENTS.md \
  .cursor \
  config/notifications \
  config/pilot.production.env.example \
  config/staging/sizing-manifest.yaml \
  gateway/envoy/listeners.yaml.j2 \
  compose/archive/docker-compose.email.yml \
  ingesters/email/settings.py \
  pilot-connector/cmd \
  pilot-connector/internal \
  pilot-connector/main.go

# Drop junk / secrets / leftover copies if they were scooped up.
git restore --staged -- \
  certs \
  config/dynamic/listeners.yaml \
  sidecar/.test-venv \
  sidecar/clients \
  admin-ui/.venv-i18n \
  admin-ui/src/BrowserFleet.jsx \
  admin-ui/src/DeviceSoftware.jsx \
  admin-ui/src/EndpointRowMenu.jsx \
  admin-ui/src/EndpointSoftware.jsx \
  admin-ui/src/Endpoints.jsx \
  admin-ui/src/WindowsAgentPanel.jsx \
  admin-ui/src/en-US.json \
  admin-ui/src/fr-FR.json \
  admin-ui/src/index.jsx \
  scripts/appliance/lab-only \
  scripts/appliance/deploy-lab-appliance-ha-dirty.sh \
  2>/dev/null || true

git status --short | head -80
echo "==== staged stat ===="
git diff --cached --stat | tail -30
