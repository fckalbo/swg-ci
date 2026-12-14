#!/usr/bin/env bash
set -euo pipefail
SIDECAR="$(docker ps --format '{{.Names}}' | grep -E 'sidecar-a' | head -1)"
CFG=/home/swg/swg-project/config/generated/wasm_plugin_config.json
JWT="$(python3 -c "import json; print(json.load(open('$CFG')).get('classify_jwt') or '')" 2>/dev/null || true)"
echo "FACT sidecar=$SIDECAR jwt_len=${#JWT}"
# Also dump DLP_SAAS_RBI_HOSTS from sidecar env via docker inspect
python3 - <<PY
import json,subprocess
name="$SIDECAR"
out=subprocess.check_output(["docker","inspect",name],text=True)
env=json.loads(out)[0]["Config"]["Env"]
for e in env:
  if e.startswith("DLP_SAAS_RBI") or e.startswith("GOBLIN_OVERFLOW"):
    print("ENV", e)
PY
probe() {
  local path="$1" method="$2" url="$3"
  echo "=== $method $path $url ==="
  python3 - "$path" "$method" "$url" "$JWT" "$SIDECAR" <<'PY'
import json,sys,subprocess,tempfile,os
path,method,url,jwt,sidecar=sys.argv[1:6]
body={"url":url,"method":method,"channel":"web"}
if jwt:
  body["jwt_token"]=jwt
raw=json.dumps(body).encode()
# F-133: Authorization via 0600 header file + docker cp (never Bearer on curl argv).
hdr_host = None
hdr_ctr = "/tmp/amastan-probe-classify.hdr"
cmd=["docker","exec","-i",sidecar,"curl","-sS","--max-time","20","-X","POST",f"http://127.0.0.1:8000{path}","-H","content-type: application/json"]
if jwt:
  fd, hdr_host = tempfile.mkstemp(prefix="amastan-hdr-", dir="/tmp")
  os.close(fd)
  os.chmod(hdr_host, 0o600)
  with open(hdr_host, "w", encoding="utf-8") as f:
    f.write("Authorization: Bearer " + jwt + "\n")
  subprocess.run(["docker", "cp", hdr_host, f"{sidecar}:{hdr_ctr}"], check=True)
  cmd += ["-H", f"@{hdr_ctr}"]
cmd += ["--data-binary", "@-"]
try:
  p=subprocess.run(cmd,input=raw,capture_output=True)
finally:
  if hdr_host:
    try:
      os.unlink(hdr_host)
    except OSError:
      pass
    subprocess.run(["docker", "exec", sidecar, "rm", "-f", hdr_ctr], capture_output=True)
sys.stdout.write(p.stdout.decode()[:2500]+"\n")
if p.stderr:
  sys.stderr.write(p.stderr.decode()[:500]+"\n")
print("exit", p.returncode)
PY
}
for url in "https://chatgpt.com:443" "https://chatgpt.com/" "http://chatgpt.com/"; do
  for method in CONNECT GET; do
    for path in /classify/fast /classify; do
      probe "$path" "$method" "$url"
    done
  done
done
# domain extract check
docker exec -i "$SIDECAR" python3 - <<'PY'
from sidecar.app.classifier_utils import extract_hostname, normalize_hostname_idna
from sidecar.app.policy.service import host_matches_saas_rbi
from sidecar.app import config
print("DLP_SAAS_RBI_HOSTS", getattr(config,"DLP_SAAS_RBI_HOSTS",None))
for u in ["https://chatgpt.com:443","https://chatgpt.com/","chatgpt.com:443"]:
  h=normalize_hostname_idna(extract_hostname(u) or "")
  print(u, "->", repr(h), "match", host_matches_saas_rbi(h))
PY
