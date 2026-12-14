#!/usr/bin/env bash
# ForceCommand-safe: push a prebuilt Admin UI dist into the live nginx container.
# Expects DIST_SRC (default /tmp/admin-ui-dist) populated from laptop build.
set -euo pipefail
C=swg-project-admin-ui-1
HTML=/usr/share/nginx/html
DIST_SRC="${DIST_SRC:-/tmp/admin-ui-dist}"

[ -d "$DIST_SRC" ] || { echo "ERROR: missing $DIST_SRC"; exit 1; }
[ -f "$DIST_SRC/index.html" ] || { echo "ERROR: missing $DIST_SRC/index.html"; exit 1; }
docker ps --format '{{.Names}}' | grep -qx "$C" || { echo "ERROR: $C not running"; exit 1; }

docker exec "$C" sh -c "rm -rf ${HTML}/assets && mkdir -p ${HTML}/assets"
docker cp "${DIST_SRC}/." "${C}:${HTML}/"

ok_wizard="$(docker exec "$C" sh -c "grep -Rq 'agent-install-wizard' ${HTML}/assets && echo yes || echo no")"
ok_health="$(docker exec "$C" sh -c "grep -RqE 'notConfigured|groupSensors|data-health-group' ${HTML}/assets && echo yes || echo no")"
ok_fmt="$(docker exec "$C" sh -c "grep -Rq 'not_configured' ${HTML}/assets/formatApiError*.js ${HTML}/assets 2>/dev/null; grep -RqE 'apiErrorHonesty|not_configured:' ${HTML}/assets && echo yes || echo no")"

echo "  OK  dist pushed → ${C}:${HTML}"
echo "  OK  wizard=${ok_wizard} health=${ok_health} formatApiError=${ok_fmt}"
[[ "$ok_wizard" == "yes" ]] || { echo "FAIL wizard marker"; exit 1; }
[[ "$ok_health" == "yes" ]] || { echo "FAIL health marker"; exit 1; }
echo "APPLY_ADMIN_UI_DIST_DONE"
