#!/usr/bin/env bash
# Directory bind mount + SIGHUP: after atomic_replace the served :8443 cert must match the promoted leaf.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
# Under AMASTAN_REQUIRE_LIVE=1 a missing docker CLI *or* unusable daemon/runtime is FAIL.
# Without the gate, missing CLI stays soft-SKIP exit 0.
if ! command -v docker >/dev/null 2>&1; then
  if [[ "${AMASTAN_REQUIRE_LIVE:-}" == "1" ]]; then
    echo "FAIL: AMASTAN_REQUIRE_LIVE=1 but docker is not available" >&2
    exit 1
  fi
  echo "SKIP: docker not available"
  exit 0
fi
if docker info >/dev/null 2>&1; then
  DOCKER=(docker)
elif command -v sudo >/dev/null 2>&1 && sudo -n docker info >/dev/null 2>&1; then
  DOCKER=(sudo docker)
elif [[ "${AMASTAN_REQUIRE_LIVE:-}" == "1" ]]; then
  echo "FAIL: AMASTAN_REQUIRE_LIVE=1 but docker daemon/container runtime is not available" >&2
  exit 1
else
  DOCKER=(sudo docker)
fi

WORKDIR="$(mktemp -d)"
HOST_CERTS="${WORKDIR}/host-certs"
mkdir -p "${HOST_CERTS}"

cleanup() {
  rm -rf "${WORKDIR}"
  "${DOCKER[@]}" rm -f swg-admin-ui-mount-rotation >/dev/null 2>&1 || true
}
trap cleanup EXIT

META="$(python3 - <<'PY' "${HOST_CERTS}" "${ROOT}"
import sys
from pathlib import Path

host_certs, root = Path(sys.argv[1]), Path(sys.argv[2])
sys.path.insert(0, str(root / "scripts" / "runtime"))
import cert_rotation_lib as crl  # noqa: E402
from certmgmt.crypto import generate_ca_pem, issue_leaf_pem  # noqa: E402
from certmgmt.ca_store import fingerprint_sha256  # noqa: E402
from cryptography import x509  # noqa: E402

ca_pem, ca_key = generate_ca_pem("Mount Rotation CA", key_size=2048)
ca_cert = host_certs / "ca.crt"
ca_cert.write_text(ca_pem, encoding="utf-8")
(host_certs / "ca.key").write_text(ca_key, encoding="utf-8")
leaf_pem, leaf_key = issue_leaf_pem(
    "127.0.0.1", ca_cert, host_certs / "ca.key", ip_sans=["127.0.0.1"], validity_days=30
)
cert_path = host_certs / "admin-ui.crt"
key_path = host_certs / "admin-ui.key"
cert_path.write_text(leaf_pem, encoding="utf-8")
key_path.write_text(leaf_key, encoding="utf-8")
key_path.chmod(0o600)
leaf = x509.load_pem_x509_certificate(leaf_pem.encode())
fp_before = fingerprint_sha256(leaf)
(host_certs / ".fp-before").write_text(fp_before, encoding="utf-8")

leaf2_pem, leaf2_key = issue_leaf_pem(
    "127.0.0.1", ca_cert, host_certs / "ca.key", ip_sans=["127.0.0.1"], validity_days=90
)
stage_cert = host_certs / ".rotate" / "admin-ui.crt.new"
stage_key = host_certs / ".rotate" / "admin-ui.key.new"
stage_cert.parent.mkdir(parents=True, exist_ok=True)
stage_cert.write_text(leaf2_pem, encoding="utf-8")
stage_key.write_text(leaf2_key, encoding="utf-8")
# defer promotion until container is running (script continues in bash)
(host_certs / ".stage-cert").write_text(str(stage_cert), encoding="utf-8")
(host_certs / ".stage-key").write_text(str(stage_key), encoding="utf-8")
leaf2 = x509.load_pem_x509_certificate(leaf2_pem.encode())
fp_after = fingerprint_sha256(leaf2)
(host_certs / ".fp-after").write_text(fp_after, encoding="utf-8")
print(fp_before)
print(fp_after)
PY
)"

FP_BEFORE="$(printf '%s' "${META}" | sed -n '1p')"
FP_AFTER="$(printf '%s' "${META}" | sed -n '2p')"
if [[ "${FP_BEFORE}" == "${FP_AFTER}" ]]; then
  echo "FAIL: test setup did not produce distinct fingerprints"
  exit 1
fi

echo "==> docker build admin-ui/Dockerfile.prod"
"${DOCKER[@]}" build -f "${ROOT}/admin-ui/Dockerfile.prod" -t swg-admin-ui-mount-probe "${ROOT}/admin-ui" 2>&1 | tail -8

"${DOCKER[@]}" rm -f swg-admin-ui-mount-rotation >/dev/null 2>&1 || true
echo "==> start admin-ui HTTPS container (before promotion)"
"${DOCKER[@]}" run -d --name swg-admin-ui-mount-rotation \
  -p 127.0.0.1:18443:8443 \
  -e ADMIN_UI_SCHEME=https \
  -e SWG_MGMT_IP=127.0.0.1 \
  -v "${HOST_CERTS}:/certs:ro" \
  swg-admin-ui-mount-probe >/dev/null

for _ in $(seq 1 30); do
  if curl -sk --max-time 2 "https://127.0.0.1:18443/" >/dev/null 2>&1; then
    break
  fi
  sleep 0.5
done

SERVED_BEFORE="$(python3 - "${ROOT}" <<'PY'
import sys

root = sys.argv[1]
sys.path.insert(0, f"{root}/scripts/runtime")
from certmgmt.admin_ui_tls_probe import normalize_fingerprint_hex, probe_tls_cert_sha256

served, err = probe_tls_cert_sha256("127.0.0.1", 18443, timeout=3.0)
if err or not served:
    raise SystemExit(f"probe before failed: {err}")
print(normalize_fingerprint_hex(served))
PY
)"
EXP_BEFORE_NORM="$(python3 - "${ROOT}" "${FP_BEFORE}" <<'PY'
import sys

sys.path.insert(0, f"{sys.argv[1]}/scripts/runtime")
from certmgmt.admin_ui_tls_probe import normalize_fingerprint_hex

print(normalize_fingerprint_hex(sys.argv[2]))
PY
)"
if [[ "${SERVED_BEFORE}" != "${EXP_BEFORE_NORM}" ]]; then
  echo "FAIL: before promotion served=${SERVED_BEFORE} expected=${EXP_BEFORE_NORM}"
  exit 1
fi
echo "OK: served fingerprint before promotion matches (${FP_BEFORE})"

python3 - <<'PY' "${HOST_CERTS}" "${ROOT}"
import sys
from pathlib import Path

host_certs, root = Path(sys.argv[1]), Path(sys.argv[2])
sys.path.insert(0, str(root / "scripts" / "runtime"))
import cert_rotation_lib as crl  # noqa: E402

stage_cert = Path((host_certs / ".stage-cert").read_text(encoding="utf-8").strip())
stage_key = Path((host_certs / ".stage-key").read_text(encoding="utf-8").strip())
cert_path = host_certs / "admin-ui.crt"
key_path = host_certs / "admin-ui.key"
crl.atomic_replace(stage_cert, cert_path)
crl.atomic_replace(stage_key, key_path)
key_path.chmod(0o600)
PY

echo "==> reload admin-ui nginx after atomic_replace on bind mount"
"${DOCKER[@]}" exec swg-admin-ui-mount-rotation nginx -s reload >/dev/null 2>&1 || true
sleep 1

SERVED_AFTER=""
for _ in $(seq 1 40); do
  if SERVED_AFTER="$(python3 - <<PY
import sys
sys.path.insert(0, "${ROOT}/scripts/runtime")
from certmgmt.admin_ui_tls_probe import probe_tls_cert_sha256, normalize_fingerprint_hex
served, err = probe_tls_cert_sha256("127.0.0.1", 18443, timeout=2.0)
if err or not served:
    raise SystemExit("")
target = normalize_fingerprint_hex("${FP_AFTER}")
if normalize_fingerprint_hex(served) == target:
    print(normalize_fingerprint_hex(served))
PY
)"; then
    break
  fi
  sleep 0.25
done

if [[ -z "${SERVED_AFTER}" ]]; then
  echo "FAIL: served fingerprint did not match promoted cert within poll window"
  exit 1
fi

echo "OK: after atomic_replace + nginx reload, served :8443 fingerprint matches ${FP_AFTER}"
