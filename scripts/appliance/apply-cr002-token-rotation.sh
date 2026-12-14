#!/usr/bin/env bash
# CR-002: hot-apply short-lived classify JWT mint + 30d device TTL.
# ForceCommand-safe. No Redis/Mongo/Minio recreate. No CA. No Isolated. No Wasm rebuild.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "${ROOT}"
SIDECARS=(swg-project-sidecar-a-1 swg-project-sidecar-b-1 swg-project-sidecar-c-1 swg-project-sidecar-d-1)
SKIP_RESTART="${SKIP_RESTART:-0}"
if [[ "${1:-}" == "--skip-restart" ]]; then
  SKIP_RESTART=1
fi

strip_host_classify_jwt() {
  local path="${1:?}"
  python3 - "${path}" <<'PY'
import json
import re
import sys
from pathlib import Path

path = Path(sys.argv[1])
if not path.is_file():
    print(f"SKIP host wasm config missing: {path}")
    raise SystemExit(0)
text = path.read_text(encoding="utf-8")
match = re.search(r'"classify_jwt"\s*:\s*("(?:\\.|[^"\\])*")', text)
token = json.loads(match.group(1)) if match else ""
stripped = bool(str(token).strip()) and str(token).strip().lower() not in {
    "",
    "redacted",
    "replace_at_deploy",
    "changeme",
    "todo",
}
new, n = re.subn(r'("classify_jwt"\s*:\s*)"(?:\\.|[^"\\])*"', r'\1""', text, count=1)
if n != 1:
    print(f"ERROR: classify_jwt line replace count={n}")
    raise SystemExit(1)
if new != text:
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(new, encoding="utf-8")
    tmp.replace(path)
print(f"HOST_STRIP path={path} had_live_jwt={'yes' if stripped else 'no'} prev_len={len(str(token))} line_replace={n}")
PY
}

inspect_runtime_jwt_meta() {
  local c="${1:?}"
  docker exec -i "${c}" python - <<'PY'
import json
from pathlib import Path

try:
    import jwt
except Exception:
    jwt = None

path = Path("/etc/envoy/policy/wasm_plugin_config.json")
if not path.is_file():
    print("RUNTIME_META missing")
    raise SystemExit(0)
data = json.loads(path.read_text(encoding="utf-8"))
token = str(data.get("classify_jwt") or "")
print(f"RUNTIME_META len={len(token)}")
if not token or token.lower() in {"redacted", "replace_at_deploy", "changeme", "todo"}:
    print("RUNTIME_META placeholder_or_empty=yes")
    raise SystemExit(0)
if jwt is None:
    print("RUNTIME_META decode=skipped")
    raise SystemExit(0)
claims = jwt.decode(
    token,
    options={"verify_signature": False, "verify_exp": False, "verify_aud": False},
)
iat = int(claims.get("iat") or 0)
exp = int(claims.get("exp") or 0)
print(f"RUNTIME_META aud={claims.get('aud')} ttl={exp - iat} sub_prefix={str(claims.get('sub') or '')[:10]}")
PY
}

echo "==> strip tracked classify_jwt (never print token)"
strip_host_classify_jwt "${ROOT}/config/generated/wasm_plugin_config.json"

echo "==> runtime wasm JWT meta before apply (sidecar-a)"
inspect_runtime_jwt_meta swg-project-sidecar-a-1 || true

if [[ "${SKIP_RESTART}" != "1" ]]; then
  echo "==> docker cp CR-002 python into classify sidecars"
  for c in "${SIDECARS[@]}"; do
    if ! docker inspect "${c}" >/dev/null 2>&1; then
      echo "SKIP missing ${c}"
      continue
    fi
    docker cp "${ROOT}/sidecar/app/config.py" "${c}:/app/app/config.py"
    docker cp "${ROOT}/sidecar/app/jwt_tokens.py" "${c}:/app/app/jwt_tokens.py"
    docker cp "${ROOT}/sidecar/app/classify_service_token.py" "${c}:/app/app/classify_service_token.py"
    docker cp "${ROOT}/sidecar/app/wasm_yaml_compact.py" "${c}:/app/app/wasm_yaml_compact.py"
    docker cp "${ROOT}/sidecar/app/auth.py" "${c}:/app/app/auth.py"
    docker cp "${ROOT}/sidecar/app/edge_policy/wasm_bundle.py" "${c}:/app/app/edge_policy/wasm_bundle.py"
    echo "copied ${c}"
  done

  echo "==> restart classify sidecars (stores untouched)"
  for c in "${SIDECARS[@]}"; do
    if docker inspect "${c}" >/dev/null 2>&1; then
      docker restart "${c}"
    fi
  done

  ok=0
  for _ in $(seq 1 40); do
    if curl -sf --max-time 3 http://127.0.0.1:8010/health >/dev/null; then
      ok=1
      break
    fi
    sleep 2
  done
  [[ "${ok}" == "1" ]] || { echo "ERROR: sidecar-a /health did not recover" >&2; exit 1; }
  echo "OK: sidecar-a /health"
else
  echo "==> SKIP_RESTART=1 (code already hot-applied)"
fi

echo "==> strip leftover 365d runtime JWT, mint ~900s, patch Envoy"
docker exec -i swg-project-sidecar-a-1 python - <<'PY'
import asyncio
import json
from pathlib import Path

from app.classify_service_token import peek_classify_token_claims, resolve_classify_service_token
from app.edge_policy.wasm_bundle import _atomic_write_json
from app.edge_policy.wasm_envoy_patch import apply_wasm_plugin_envoy_patch

runtime = Path("/etc/envoy/policy/wasm_plugin_config.json")
data = json.loads(runtime.read_text(encoding="utf-8"))
old = str(data.get("classify_jwt") or "")
old_ttl = None
if old and old.lower() not in {"redacted", "replace_at_deploy", "changeme", "todo"}:
    try:
        claims = peek_classify_token_claims(old)
        old_ttl = int(claims.get("exp") or 0) - int(claims.get("iat") or 0)
    except Exception:
        old_ttl = -1
minted = resolve_classify_service_token("")
data["classify_jwt"] = minted
_atomic_write_json(runtime, data)
new_ttl = None
aud = None
if minted:
    claims = peek_classify_token_claims(minted)
    aud = claims.get("aud")
    new_ttl = int(claims.get("exp") or 0) - int(claims.get("iat") or 0)
print(
    f"RUNTIME_MINT stripped_old_len={len(old)} old_ttl={old_ttl} "
    f"new_len={len(minted)} new_ttl={new_ttl} aud={aud}"
)
print("REPO_SANITIZE skipped (/swg-repo is ro; host strip already emptied tracked classify_jwt)")

result = asyncio.run(apply_wasm_plugin_envoy_patch())
print("ENVOY_PATCH", {k: result.get(k) for k in ("ok", "skipped", "reason", "skipped_reload")})
PY

echo "==> smoke"
curl -sf --max-time 3 http://127.0.0.1:8010/health
echo
docker exec swg-project-sidecar-a-1 printenv PILOT_DEVICE_TOKEN_TTL_SECONDS || echo "PILOT_DEVICE_TOKEN_TTL_SECONDS=<unset>"
docker exec swg-project-sidecar-a-1 printenv CLASSIFY_SERVICE_TOKEN_TTL_SECONDS || echo "CLASSIFY_SERVICE_TOKEN_TTL_SECONDS=<unset, config.py default 900>"
python3 - <<'PY'
import json
from pathlib import Path
p = Path("/home/swg/swg-project/config/generated/wasm_plugin_config.json")
data = json.loads(p.read_text(encoding="utf-8"))
print(f"TRACKED_CLASSIFY_JWT_EMPTY={'yes' if data.get('classify_jwt','')=='' else 'no'}")
PY
echo "CR002_HOT_APPLY_DONE"
