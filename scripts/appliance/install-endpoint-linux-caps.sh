#!/usr/bin/env bash
# Install SystemsAgent fanotifyd/nft helpers with CAP_SYS_ADMIN on the appliance.
# Safe for HA: does not touch docker compose / sidecars / HAProxy.
# Requires interactive sudo (passwordless sudo is not configured on lab hosts).
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
SA_SRC="${SWG_SYSTEMSAGENT:-${HOME}/SystemsAgent}"
SA_DIST="${SWG_SYSTEMSAGENT_DIST:-${SA_SRC}/dist/SWG-Agent-linux}"

echo "==> install-endpoint-linux-caps (HA-safe; no docker restart)"

if [[ "$(id -u)" -ne 0 ]]; then
  if sudo -n true 2>/dev/null; then
    exec sudo -n "$0" "$@"
  fi
  echo "ERROR: root required. Re-run: sudo $0" >&2
  echo "  (passwordless sudo unavailable — operator must enter password)" >&2
  exit 1
fi

LIBDIR=/usr/lib/swg-agent
UNITDIR=/etc/systemd/system
mkdir -p "$LIBDIR/nft" "$UNITDIR"

if [[ -x "${SA_DIST}/native/fanotifyd" ]]; then
  install -m 0755 "${SA_DIST}/native/fanotifyd" "$LIBDIR/fanotifyd"
elif [[ -x "${SA_DIST}/native/linux/fanotifyd" ]]; then
  install -m 0755 "${SA_DIST}/native/linux/fanotifyd" "$LIBDIR/fanotifyd"
elif [[ -d "$SA_SRC" ]]; then
  export PATH="${PATH:-}:/home/odinzero/sdk/go/bin:/usr/local/go/bin"
  (cd "$SA_SRC" && CGO_ENABLED=0 go build -o "$LIBDIR/fanotifyd" ./native/linux/fanotifyd)
else
  echo "ERROR: no fanotifyd binary (sync SystemsAgent dist first)" >&2
  exit 1
fi

if [[ -d "${SA_DIST}/native/nft" ]]; then
  cp -a "${SA_DIST}/native/nft/." "$LIBDIR/nft/"
elif [[ -d "${SA_SRC}/native/linux/nft" ]]; then
  cp -a "${SA_SRC}/native/linux/nft/." "$LIBDIR/nft/"
fi
chmod 0755 "$LIBDIR/nft/apply.sh" 2>/dev/null || true

for u in swg-fanotifyd.service swg-nft-apply.service swg-agent.service; do
  src=""
  for cand in \
    "${SA_DIST}/native/systemd/$u" \
    "${SA_DIST}/native/linux/systemd/$u" \
    "${SA_SRC}/native/linux/systemd/$u"; do
    [[ -f "$cand" ]] && src="$cand" && break
  done
  [[ -n "$src" ]] && install -m 0644 "$src" "$UNITDIR/$u"
done

if command -v setcap >/dev/null 2>&1; then
  setcap 'cap_sys_admin,cap_net_admin,cap_dac_read_search=ep' "$LIBDIR/fanotifyd" || \
    echo "WARN: setcap failed; AmbientCapabilities on unit still apply"
fi
getcap "$LIBDIR/fanotifyd" || true

systemctl daemon-reload
systemctl enable swg-fanotifyd.service 2>/dev/null || true
systemctl restart swg-fanotifyd.service || systemctl start swg-fanotifyd.service || true

# Short open_perm probe against /tmp (does not touch HA containers)
timeout 3s "$LIBDIR/fanotifyd" -mark /tmp 2>/tmp/swg-fan-probe.err | head -1 | tee /tmp/swg-fan-probe.out || true
if grep -q 'open_perm' /tmp/swg-fan-probe.out 2>/dev/null; then
  echo "FAN_OPEN_PERM_OK"
else
  echo "FAN_PROBE: $(cat /tmp/swg-fan-probe.out 2>/dev/null || true)"
  echo "See /tmp/swg-fan-probe.err"
fi

echo "==> install-endpoint-linux-caps done (docker HA untouched)"
docker ps --format '{{.Names}} {{.Status}}' 2>/dev/null | grep -E 'haproxy|sidecar-a' || true
