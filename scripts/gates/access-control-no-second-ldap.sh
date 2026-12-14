#!/usr/bin/env bash
# CI gate: Access Control must never grow a second LDAP bind (Pattern Z).
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "${ROOT}"

fail=0
if rg -n "bind_password|bind_dn|ldap_url" admin-ui/src/features/access sidecar/app/access 2>/dev/null | grep -v '^Binary'; then
  echo "FAIL: LDAP bind fields under access surfaces"
  fail=1
fi
if rg -n "Connect AD|Add Directory|Configure LDAP" admin-ui/src/features/access 2>/dev/null | grep -v '^Binary'; then
  echo "FAIL: Connect AD copy under Access UI"
  fail=1
fi
if rg -n "import ldap3|from ldap3|import ldap\b" sidecar/app/access 2>/dev/null | grep -v '^Binary'; then
  echo "FAIL: direct LDAP client under sidecar/app/access"
  fail=1
fi
if [[ "$fail" -ne 0 ]]; then
  exit 1
fi
echo "PASS access-control-no-second-ldap"
exit 0
