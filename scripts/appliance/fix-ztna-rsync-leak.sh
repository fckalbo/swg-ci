#!/usr/bin/env bash
# Remove ZTNA files accidentally rsynced into sidecar/app/ root; restore __init__.py.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "${ROOT}"
git checkout -- sidecar/app/__init__.py
rm -f sidecar/app/routes.py sidecar/app/config_render.py sidecar/app/pomerium_client.py
# metrics.py may be legitimate elsewhere — only remove if it looks like ztna metrics
if [[ -f sidecar/app/metrics.py ]] && grep -q 'amastan_pomerium_up\|amastan_ztna_apps' sidecar/app/metrics.py 2>/dev/null; then
  rm -f sidecar/app/metrics.py
fi
if [[ -f sidecar/app/store.py ]] && grep -q 'ztna_apps' sidecar/app/store.py 2>/dev/null; then
  rm -f sidecar/app/store.py
fi
# Ensure ztna package intact
test -f sidecar/app/ztna/routes.py
test -f sidecar/app/ztna/__init__.py
echo "fix-ztna-rsync-leak: cleaned"
head -5 sidecar/app/__init__.py
ls sidecar/app/ztna/
