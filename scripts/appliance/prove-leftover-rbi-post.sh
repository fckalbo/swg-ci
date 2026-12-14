#!/usr/bin/env bash
# POST /admin/rbi/sessions after TLS verify off. Empty image catalog is a residual.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "${ROOT}"
python3 - <<'PY'
import json, subprocess, urllib.request, urllib.error
tok = subprocess.check_output(
    ["python3", "scripts/identity/generate_jwt.py", "--sub", "leftover-rbi-post",
     "--tenant_id", "global", "--roles", "admin"],
    stderr=subprocess.DEVNULL,
    text=True,
).strip().splitlines()[-1]
req = urllib.request.Request(
    "http://127.0.0.1:8010/admin/rbi/sessions",
    data=json.dumps({"url": "https://example.com/", "duration_minutes": 5}).encode(),
    method="POST",
    headers={"Authorization": "Bearer " + tok, "Content-Type": "application/json"},
)
try:
    with urllib.request.urlopen(req, timeout=20) as r:
        print("FACT rbi_post", r.status, r.read().decode()[:400])
except urllib.error.HTTPError as e:
    body = e.read().decode()[:400]
    print("FACT rbi_post", e.code, body)
    if e.code == 503 and "unavailable" in body.lower():
        raise SystemExit("FAIL: Goblin still unavailable")
    print("RESIDUAL: RBI POST not 503-unavailable (image catalog/API token may still be empty)")
PY
