#!/usr/bin/env bash
# Gate B — real-URL classify profile + unique-host burst (miss-heavy coalescing path).
#
#   ./scripts/load-test/lab-pilot-realurl-profile.sh
#   UNIQUE_HOSTS=50 DURATION=30 ./scripts/load-test/lab-pilot-realurl-profile.sh
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
# shellcheck disable=SC1091
source "${ROOT}/scripts/lib/amastan-secret-env.sh"
cd "$ROOT"

PROXY="${PROXY_URL:-http://127.0.0.1:80}"
REALURL_ROUNDS="${REALURL_ROUNDS:-2}"
DURATION="${DURATION:-20}"
WORKERS="${WORKERS:-10}"
OUT="${OUT_DIR:-${ROOT}/benchmark-results/pilot-realurl-$(date +%Y%m%d-%H%M%S)}"
CLASSIFY_P95_MAX_MS="${CLASSIFY_P95_MAX_MS:-800}"
ERROR_MAX_PCT="${ERROR_MAX_PCT:-30}"
CLASSIFY_MIN_OK="${CLASSIFY_MIN_OK:-20}"

mkdir -p "$OUT"

REAL_URLS=(
  "http://example.com/"
  "http://example.org/"
  "http://www.wikipedia.org/"
  "http://www.debian.org/"
  "http://www.kernel.org/"
  "http://nginx.org/"
  "http://www.python.org/"
  "http://nodejs.org/"
  "http://www.rust-lang.org/"
  "http://www.w3.org/"
  "http://www.iana.org/"
  "http://www.cloudflare.com/"
  "http://letsencrypt.org/"
  "http://www.mozilla.org/"
  "http://archive.org/"
  "http://www.gutenberg.org/"
  "http://httpd.apache.org/"
  "http://tools.ietf.org/"
  "http://www.digicert.com/"
  "http://www.eff.org/"
)

JWT="$(python3 "${ROOT}/scripts/identity/generate_jwt.py" \
  --sub pilot-realurl --tenant_id global --audience swg-classify 2>/dev/null | tail -1)"
[[ -n "$JWT" ]] || { echo "FAIL: JWT mint" >&2; exit 1; }

triton_infer_total() {
  docker exec swg-project-triton-1 curl -sf localhost:8002/metrics 2>/dev/null \
    | awk '/^nv_inference_request_success\{/{sum+=$2} END{printf "%.0f", sum+0}'
}

echo "==> Pilot real-URL profile → $OUT"

real_ok=0 real_fail=0
: >"$OUT/realurl-failures.log"
for round in $(seq 1 "$REALURL_ROUNDS"); do
  for url in "${REAL_URLS[@]}"; do
    code="$(curl -sf -o /dev/null -w '%{http_code}' --max-time 25 -x "$PROXY" "$url" 2>/dev/null || echo 000)"
    if [[ "$code" =~ ^[23] ]]; then
      real_ok=$((real_ok + 1))
    else
      real_fail=$((real_fail + 1))
      echo "round=$round url=$url code=$code" >>"$OUT/realurl-failures.log"
    fi
  done
done
real_total=$((real_ok + real_fail))
real_err_pct=0
[[ "$real_total" -gt 0 ]] && real_err_pct=$(( real_fail * 100 / real_total ))

tb="$(triton_infer_total)"
# F-133: JWT via --env-file (never docker -e JWT= on argv).
_classify_env="$(amastan_env_file "JWT=${JWT}" "DURATION=${DURATION}" "WORKERS=${WORKERS}")"
classify_json="$(docker exec \
  --env-file "${_classify_env}" \
  swg-project-sidecar-b-1 python3 -c "
import concurrent.futures, json, os, time, urllib.request

TARGETS = ['http://sidecar-b:8000', 'http://sidecar-c:8000', 'http://sidecar-d:8000']
jwt = os.environ['JWT']
duration = int(os.environ.get('DURATION', '30'))
workers = int(os.environ.get('WORKERS', '25'))
stop = time.monotonic() + duration
lat = []

def worker(wid, stop_at):
    ok = fail = 0
    i = 0
    while time.monotonic() < stop_at:
        host = f'host-{wid}-{i}.pilot-realurl.test.invalid'
        url = f'http://{host}/'
        base = TARGETS[(wid + i) % len(TARGETS)]
        body = json.dumps({'url': url, 'method': 'GET', 'jwt_token': jwt}).encode()
        req = urllib.request.Request(
            f'{base}/classify', data=body, method='POST',
            headers={'Content-Type': 'application/json'},
        )
        t0 = time.perf_counter()
        try:
            with urllib.request.urlopen(req, timeout=45) as r:
                r.read()
            lat.append((time.perf_counter() - t0) * 1000)
            ok += 1
        except Exception:
            fail += 1
            time.sleep(0.05)
        i += 1
    return ok, fail

total_ok = total_fail = 0
with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as pool:
    futs = [pool.submit(worker, i, stop) for i in range(workers)]
    for f in concurrent.futures.as_completed(futs):
        o, e = f.result()
        total_ok += o
        total_fail += e

lat.sort()

def pct(p):
    if not lat:
        return None
    i = min(len(lat) - 1, max(0, int(len(lat) * p / 100) - 1))
    return round(lat[i], 2)

print(json.dumps({
    'workers': workers,
    'duration_s': duration,
    'ok': total_ok,
    'fail': total_fail,
    'p50_ms': pct(50),
    'p95_ms': pct(95),
    'max_ms': round(max(lat), 2) if lat else None,
}))
")"

ta="$(triton_infer_total)"
triton_delta=$(( ta - tb ))

echo "$classify_json" >"$OUT/classify-burst.json"

python3 - <<PY
import json, sys

out = "$OUT"
c = json.load(open(f"{out}/classify-burst.json"))
real_ok = $real_ok
real_fail = $real_fail
real_err_pct = $real_err_pct
triton_delta = $triton_delta
p95max = $CLASSIFY_P95_MAX_MS
errmax = $ERROR_MAX_PCT
min_ok = $CLASSIFY_MIN_OK

report = f"""# Pilot real-URL profile

- Real URL via proxy: ok={real_ok} fail={real_fail} err_pct={real_err_pct}%
- Unique-host classify burst: ok={c.get('ok')} fail={c.get('fail')} p50={c.get('p50_ms')}ms p95={c.get('p95_ms')}ms
- Triton infer delta: {triton_delta}
"""
with open(f"{out}/REPORT.md", "w") as f:
    f.write(report)
with open(f"{out}/summary.json", "w") as f:
    json.dump({
        "realurl": {"ok": real_ok, "fail": real_fail, "err_pct": real_err_pct},
        "classify_burst": c,
        "triton_delta": triton_delta,
    }, f, indent=2)

print(report)
fail = 0
if real_err_pct > errmax:
    print(f"FAIL: real-URL error rate {real_err_pct}% > {errmax}%")
    fail = 1
p95 = c.get("p95_ms")
if p95 is not None and p95 > p95max:
    print(f"FAIL: classify p95 {p95}ms > {p95max}")
    fail = 1
if c.get("ok", 0) < min_ok:
    print(f"FAIL: classify burst ok={c.get('ok')} < {min_ok}")
    fail = 1
if fail:
    sys.exit(1)
print("PASS: pilot real-URL profile")
PY

echo "Wrote $OUT/REPORT.md"
