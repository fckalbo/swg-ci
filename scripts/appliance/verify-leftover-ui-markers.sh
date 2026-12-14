#!/usr/bin/env bash
set -euo pipefail
C=swg-project-admin-ui-1
HTML=/usr/share/nginx/html
fail=0
check() {
  local pat="$1" label="$2"
  if docker exec "$C" sh -c "grep -RqE '$pat' ${HTML}/assets"; then
    echo "OK: $label"
  else
    echo "FAIL: $label ($pat)"
    fail=1
  fi
}
check 'apiErrorHonesty|HonestyErrorAlert' 'honesty alert helper'
check 'audit/bundle' 'audit bundle route'
check 'not_configured' 'not_configured honesty'
check 'agent-install-wizard' 'wizard'
[[ $fail -eq 0 ]] || exit 1
echo VERIFY_LEFTOVER_UI_MARKERS_OK
