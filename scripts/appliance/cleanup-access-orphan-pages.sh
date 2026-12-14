#!/usr/bin/env bash
# ForceCommand-safe: remove Access pages superseded by Inside/Outside/Matrix.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
rm -f \
  "${ROOT}/admin-ui/src/features/access/EntitlementsPage.jsx" \
  "${ROOT}/admin-ui/src/features/access/SystemsPage.jsx" \
  "${ROOT}/admin-ui/src/features/access/PrivateAppsPage.jsx" \
  "${ROOT}/admin-ui/src/pages/AccessSystems.jsx" \
  "${ROOT}/admin-ui/src/pages/PrivateApps.jsx"
# Mistaken drop from earlier rsync of AppLayout into src/
rm -f "${ROOT}/admin-ui/src/AppLayout.jsx"
echo "cleanup-access-orphan-pages: DONE"
ls "${ROOT}/admin-ui/src/features/access/"
ls "${ROOT}/admin-ui/src/pages/"Access*.jsx 2>/dev/null || true
