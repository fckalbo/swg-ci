#!/usr/bin/env bash
# W3-E host experiment: run only EgressGuardLiveTests (AMASTAN_REQUIRE_LIVE=1) against named
# envoy-standard template variants. Test tooling only — does not change product defaults.
#
# Usage:
#   scripts/ci/w3e-w1f-variants.sh [variant ...]
#
# Mechanism (host evidence, fold into bisect):
#   W1-F netns has 4 ephemeral ports (40000–40003) shared with DFP. Wasm classifies per
#   destination port (8 tunnels → 8 TCP to sidecar:8000). Classify sockets on that shared
#   pool starve it (TIME_WAIT + optional connect-failure retry). Pool caps do not help:
#     r3s-like + health                → 8×503
#     r3s-like + health REMOVED        → 5×503 / 3×200 (81,82,85,86,88 vs 83,84,87)
#     r3s-like + max_connections: 1    → 6×503 / 2×200   [supervisor: cap does not help]
#     HTTP/1.1 keep-alive stub + cap   → 3×503 / 5×200   [fixture close-every-response is not the sole cause]
#     programme/r1.1.0 (no hop)        → 8×200
#   r5 product (F-352): SO_LINGER abortive close on sidecar_upstream (no TIME_WAIT) +
#   one-req-per-conn + health reuse. No fixed source_address (refused: one TCP per address
#   caps classify concurrency). Host linger-only isolation: EgressGuardLiveTests 13/13.
#   Do not change the W1-F fixture; keep-alive remains deferred.
#
# Variants:
#   r5                     linger + health + retry hop (final design)             EXPECT=pass
#   r5-nohealth            r5 with health/outlier stripped (linger kept)          EXPECT=pass
#   r5-nopipe              programme-like: direct sidecar-a:8000, no retry hop    EXPECT=pass
#   r5-nolinger            strip SO_LINGER bind (back on ephemeral TIME_WAIT)     EXPECT=fail
#   r5-nolinger-nohealth   no linger + no health (≈ supervisor 5/3)               EXPECT=fail
#
# Default: r5 r5-nohealth r5-nopipe r5-nolinger r5-nolinger-nohealth
#
# One result line per variant:
#   VARIANT=<name> EXPECT=<pass|fail> RESULT=<pass|fail|error> MATCH=<ok|MISMATCH> RC=<n> DETAIL=<summary>
# Exit 0 only when every variant's RESULT matches EXPECT (controls that fail the test are ok).
#
# Requires: docker, amastan/envoy:dev, python3, pytest. Cleans w1f-egress-* containers/networks
# on exit (including failure) via trap.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT"

TMP="$(mktemp -d "${TMPDIR:-/tmp}/w3e-w1f-variants.XXXXXX")"
TPL_STD="$ROOT/config/envoy-standard.yaml.tmpl"
BACKUP="$TMP/envoy-standard.yaml.tmpl.orig"
cp -a "$TPL_STD" "$BACKUP"

cleanup() {
  local ec=$?
  if [[ -f "$BACKUP" ]]; then
    cp -a "$BACKUP" "$TPL_STD" || true
  fi
  if command -v docker >/dev/null 2>&1; then
    local ids nets
    ids="$(docker ps -aq --filter "name=^w1f-egress-" 2>/dev/null || true)"
    if [[ -n "${ids}" ]]; then
      # shellcheck disable=SC2086
      docker rm -f ${ids} >/dev/null 2>&1 || true
    fi
    nets="$(docker network ls -q --filter "name=w1f-egress-" 2>/dev/null || true)"
    if [[ -n "${nets}" ]]; then
      # shellcheck disable=SC2086
      docker network rm ${nets} >/dev/null 2>&1 || true
    fi
  fi
  rm -rf "$TMP"
  exit "$ec"
}
trap cleanup EXIT INT TERM

PY="${PY:-python3}"

run_pytest() {
  AMASTAN_REQUIRE_LIVE=1 "$PY" -m pytest -q -p no:cacheprovider -o addopts= \
    tests/scripts/test_proxy_internal_dest_guard.py::EgressGuardLiveTests \
    "$@"
}

expect_for() {
  case "$1" in
    r5|r5-nohealth|r5-nopipe) echo pass ;;
    r5-nolinger|r5-nolinger-nohealth) echo fail ;;
    *) echo pass ;;
  esac
}

strip_health_outlier() {
  "$PY" - <<'PY'
from pathlib import Path
import re
path = Path("config/envoy-standard.yaml.tmpl")
text = path.read_text(encoding="utf-8")
m = re.search(r"(?m)^    - name: sidecar_upstream\n", text)
if not m:
    raise SystemExit("sidecar_upstream not found")
start = m.start()
m2 = re.search(r"(?m)^    - name: |^admin:", text[m.end():])
end = m.end() + (m2.start() if m2 else len(text) - m.end())
block = text[start:end]
block2 = re.sub(
    r"(?ms)^      health_checks:\n(?:.*?\n)(?=      outlier_detection:)",
    "",
    block,
    count=1,
)
block2 = re.sub(
    r"(?ms)^      outlier_detection:\n(?:.*?\n)(?=      circuit_breakers:)",
    "",
    block2,
    count=1,
)
if block2 == block:
    raise SystemExit("failed to strip health/outlier from sidecar_upstream")
path.write_text(text[:start] + block2 + text[end:], encoding="utf-8")
PY
}

strip_sidecar_upstream_linger() {
  # Remove F-352 SO_LINGER so classify falls back onto the ephemeral pool with TIME_WAIT
  # (r3s-like control). Leaves health/retry hop intact unless strip_health_outlier also runs.
  "$PY" - <<'PY'
from pathlib import Path
import re
path = Path("config/envoy-standard.yaml.tmpl")
text = path.read_text(encoding="utf-8")
text2, n = re.subn(
    r"(?ms)^      # F-352: SOL_SOCKET/SO_LINGER.*?\n"
    r"      upstream_bind_config:\n"
    r"        socket_options:\n"
    r"          - \{ description: amastan-sidecar-abortive-close,.*\}\n",
    "",
    text,
    count=1,
)
if n != 1:
    text2, n = re.subn(
        r"(?ms)^      upstream_bind_config:\n"
        r"        socket_options:\n"
        r"          - \{ description: amastan-sidecar-abortive-close,.*\}\n",
        "",
        text,
        count=1,
    )
if n != 1:
    raise SystemExit(f"sidecar_upstream linger strip count={n}")
if "amastan-sidecar-abortive-close" in text2:
    raise SystemExit("F-352 linger still present after strip")
path.write_text(text2, encoding="utf-8")
PY
}

apply_r5() {
  cp -a "$BACKUP" "$TPL_STD"
}

apply_r5_nohealth() {
  cp -a "$BACKUP" "$TPL_STD"
  strip_health_outlier
}

apply_r5_nolinger() {
  cp -a "$BACKUP" "$TPL_STD"
  strip_sidecar_upstream_linger
}

apply_r5_nolinger_nohealth() {
  cp -a "$BACKUP" "$TPL_STD"
  strip_sidecar_upstream_linger
  strip_health_outlier
}

apply_r5_nopipe() {
  cp -a "$BACKUP" "$TPL_STD"
  "$PY" - <<'PY'
from pathlib import Path
import re
path = Path("config/envoy-standard.yaml.tmpl")
text = path.read_text(encoding="utf-8")
text2, n_listener = re.subn(
    r"(?ms)^    - name: sidecar_classify_retry_listener\n"
    r"(?:.*?\n)(?=    - name: smtp_inline_ingress\n)",
    "",
    text,
    count=1,
)
if n_listener != 1:
    raise SystemExit(f"retry listener strip count={n_listener}")
old = """    - name: sidecar_cluster
      connect_timeout: 1s
      type: STATIC
      lb_policy: ROUND_ROBIN
      load_assignment:
        cluster_name: sidecar_cluster
        endpoints:
          - lb_endpoints:
              - endpoint:
                  address:
                    pipe:
                      path: /tmp/amastan-sidecar-classify-retry.sock
"""
new = """    - name: sidecar_cluster
      connect_timeout: 5s
      type: STRICT_DNS
      lb_policy: LEAST_REQUEST
      dns_refresh_rate: 5s
      dns_failure_refresh_rate:
        base_interval: 1s
        max_interval: 5s
      common_http_protocol_options:
        idle_timeout: 90s
        max_requests_per_connection: 1
      load_assignment:
        cluster_name: sidecar_cluster
        endpoints:
          - lb_endpoints:
              - endpoint:
                  address:
                    socket_address:
                      address: sidecar-a
                      port_value: 8000
"""
if old not in text2:
    raise SystemExit("sidecar_cluster pipe block not found for nopipe variant")
text2 = text2.replace(old, new, 1)
text2, n_up = re.subn(
    r"(?ms)^    # Standard layout: single sidecar-a.*?\n"
    r"    - name: sidecar_upstream\n"
    r"(?:.*?\n)(?=    # OTel collector cluster)",
    "",
    text2,
    count=1,
)
if n_up != 1:
    raise SystemExit(f"sidecar_upstream strip count={n_up}")
path.write_text(text2, encoding="utf-8")
PY
}

port_sharing_detail() {
  local log="$1"
  # Prefer the JSON-ish port-sharing dump if pytest printed it.
  if grep -q "W1-F port sharing" "$log" 2>/dev/null; then
    "$PY" - "$log" <<'PY'
import re, sys
text = open(sys.argv[1], encoding="utf-8", errors="replace").read()
m = re.search(r"W1-F port sharing.*?(\{.*?\n\})", text, re.S)
if not m:
    print("")
    raise SystemExit(0)
blob = m.group(1)
codes = re.findall(r'allowed\.passthrough\.test:(\d+)":\s*"HTTP/1\.1 (\d+)', blob)
if not codes:
    print("")
    raise SystemExit(0)
ok = sorted(p for p, c in codes if c == "200")
bad = sorted(p for p, c in codes if c != "200")
print(f"ports_200={','.join(ok) or '-'} ports_not_200={','.join(bad) or '-'} n200={len(ok)} nbad={len(bad)}")
PY
  fi
}

run_variant() {
  local name="$1"
  local expect
  expect="$(expect_for "$name")"
  local log="$TMP/${name}.log"
  case "$name" in
    r5) apply_r5 ;;
    r5-nohealth) apply_r5_nohealth ;;
    r5-nopipe) apply_r5_nopipe ;;
    r5-nolinger) apply_r5_nolinger ;;
    r5-nolinger-nohealth) apply_r5_nolinger_nohealth ;;
    *)
      echo "VARIANT=${name} EXPECT=? RESULT=error MATCH=MISMATCH RC=2 DETAIL=unknown_variant" >&2
      return 2
      ;;
  esac
  set +e
  run_pytest >"$log" 2>&1
  local rc=$?
  set -e
  cp -a "$BACKUP" "$TPL_STD"

  local detail
  detail="$(
    grep -E "passed|failed|error" "$log" | tail -n 1 | tr -s '[:space:]' ' ' | sed 's/^ //;s/ $//'
  )"
  if [[ -z "$detail" ]]; then
    detail="$(tail -n 3 "$log" | tr '\n' ' ' | tr -s '[:space:]' ' ')"
  fi
  local ports
  ports="$(port_sharing_detail "$log" || true)"
  if [[ -n "${ports}" ]]; then
    detail="${detail}; ${ports}"
  fi

  local result=fail
  if [[ $rc -eq 0 ]]; then
    result=pass
  elif grep -Eq "ERROR|ImportError|FileNotFoundError|docker" "$log"; then
    if ! grep -Eq "AssertionError|FAILURES" "$log"; then
      result=error
    fi
  fi

  local match=MISMATCH
  if [[ $result == "$expect" ]]; then
    match=ok
  elif [[ $result == error ]]; then
    match=MISMATCH
  fi

  printf 'VARIANT=%s EXPECT=%s RESULT=%s MATCH=%s RC=%s DETAIL=%s\n' \
    "$name" "$expect" "$result" "$match" "$rc" "$detail"
  [[ $match == ok ]]
}

variants=("$@")
if [[ ${#variants[@]} -eq 0 ]]; then
  variants=(r5 r5-nohealth r5-nopipe r5-nolinger r5-nolinger-nohealth)
fi

fail=0
for v in "${variants[@]}"; do
  run_variant "$v" || fail=1
done
exit "$fail"
