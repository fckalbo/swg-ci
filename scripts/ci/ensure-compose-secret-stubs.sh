#!/usr/bin/env bash
# Make sure secrets/*.env exist so `docker compose config` can parse in a test checkout.
# It only ever CREATES a missing, empty file. It never writes to a file that exists: on an
# appliance or a lab checkout those files hold the live secrets that stack-prepare wrote
# (the first version of this script truncated them). stack-prepare rewrites all three before
# every real start, so an empty stub can never reach a running service.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
mkdir -p "${ROOT}/secrets"
for f in cert-rotator.env sidecar.env mongodb.env keycloak.env keycloak-db.env dlp-engine.env dlp-worker.env saas-posture-worker.env mail-engine.env siem-exporter.env; do
  p="${ROOT}/secrets/$f"
  if [[ -e $p || -L $p ]]; then
    continue
  fi
  ( umask 077; : >"$p" )
done
