#!/usr/bin/env bash
# r1-rc8 review B6: as root, the render hands tls.key and turn.secret to group 10001
# so goblin-control / goblin-proxy / goblin-turn(-render) can read them.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
tmp="$(mktemp -d)"; trap 'rm -rf "$tmp"' EXIT
mkdir -p "$tmp/bin"
cat >"$tmp/bin/id" <<'S'
#!/usr/bin/env bash
[[ "${1:-}" == "-u" ]] && { echo 0; exit 0; }
exec /usr/bin/id "$@"
S
cat >"$tmp/bin/chgrp" <<S
#!/usr/bin/env bash
printf '%s\n' "\$*" >>"$tmp/chgrp.log"
S
chmod +x "$tmp/bin/id" "$tmp/bin/chgrp"
PATH="$tmp/bin:$PATH" SWG_DATA_IP=10.0.3.15 SWG_MGMT_IP=10.0.2.15 \
  bash "$ROOT/scripts/goblin/render-appliance-env.sh" --fixture --out "$tmp/out" >/dev/null
grep -qx "10001 $tmp/out/tls.key $tmp/out/turn.secret" "$tmp/chgrp.log" \
  || { echo "FAIL: expected chgrp 10001 on tls.key and turn.secret; got: $(cat "$tmp/chgrp.log" 2>/dev/null)" >&2; exit 1; }
for f in tls.key turn.secret; do
  m=$(stat -c %a "$tmp/out/$f"); [[ $m == 640 ]] || { echo "FAIL: $f mode $m, want 640" >&2; exit 1; }
done
echo "PASS: render-appliance-env gives Goblin secrets to group 10001 (mode 0640)"
