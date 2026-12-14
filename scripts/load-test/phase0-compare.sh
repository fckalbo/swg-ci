#!/usr/bin/env bash
# Compare two phase0 baseline artifact dirs (Phase 5.3 before/after report helper).
set -euo pipefail

if [[ $# -lt 2 ]]; then
  echo "Usage: $0 BEFORE_DIR AFTER_DIR" >&2
  exit 2
fi

BEFORE="$1"
AFTER="$2"

read_field() {
  local dir="$1" key="$2"
  awk -F= -v k="$key" '$1==k{print $2; exit}' "$dir/stampede-after.txt" 2>/dev/null || echo "?"
}

health_ms() {
  grep -oE '/health ms: [0-9.]+' "$1/summary.md" 2>/dev/null | tail -1 | awk '{print $3}' || echo "?"
}

B_RF="$(read_field "$BEFORE" redundancy_factor)"
A_RF="$(read_field "$AFTER" redundancy_factor)"
B_TRI="$(read_field "$BEFORE" triton_delta)"
A_TRI="$(read_field "$AFTER" triton_delta)"
B_H="$(health_ms "$BEFORE")"
A_H="$(health_ms "$AFTER")"

verdict() {
  local label="$1" val="$2" op="$3" thresh="$4"
  python3 - "$label" "$val" "$op" "$thresh" <<'PY'
import sys
label, val, op, thresh = sys.argv[1:5]
try:
    v = float(val)
    t = float(thresh)
except ValueError:
    print(f"SKIP\t{label}\tval={val}")
    raise SystemExit(0)
ok = v <= t if op == "le" else v >= t
print(("PASS" if ok else "FAIL") + f"\t{label}\t{val} (target {op} {thresh})")
PY
}

echo "==> Phase 0 compare"
echo "before=$BEFORE"
echo "after=$AFTER"
echo
printf "metric\tbefore\tafter\n"
printf "redundancy_factor\t%s\t%s\n" "$B_RF" "$A_RF"
printf "triton_delta\t%s\t%s\n" "$B_TRI" "$A_TRI"
printf "health_ms\t%s\t%s\n" "$B_H" "$A_H"
echo
verdict "redundancy_factor" "$A_RF" le 1.1
verdict "health_ms_post" "$A_H" le 50
