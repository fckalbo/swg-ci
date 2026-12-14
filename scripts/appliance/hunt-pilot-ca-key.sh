#!/usr/bin/env bash
# Modulus-hunt AI-SWG Pilot CA private key via cert-rotator RW mount.
# Never prints PEM. Copies a MATCH to lab-secrets/pilot-ca.key (mode 600).
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT"
SECRETS="${SWG_LAB_SECRETS:-${HOME}/lab-secrets}"
mkdir -p "$SECRETS"
chmod 700 "$SECRETS" || true
OUT="${SWG_HUNT_OUT:-${SECRETS}/pilot-ca-hunt.txt}"
: >"$OUT"

WANT_CRT="${TMPDIR:-/tmp}/pilot-ca-head.crt"
git -C "$ROOT" show HEAD:certs/ca.crt >"$WANT_CRT"
WANT_MOD="$(openssl x509 -in "$WANT_CRT" -noout -modulus)"
WANT_SUB="$(openssl x509 -in "$WANT_CRT" -noout -subject -nameopt RFC2253)"
WANT_FP="$(openssl x509 -in "$WANT_CRT" -noout -fingerprint -sha256 | tr -d ':')"
{
  echo "WANT subject ${WANT_SUB}"
  echo "WANT sha256 ${WANT_FP}"
} | tee -a "$OUT"

IMAGE="$(docker inspect -f '{{.Config.Image}}' swg-project-cert-rotator-1 2>/dev/null || true)"
if [[ -z "$IMAGE" ]]; then
  IMAGE="$(docker inspect -f '{{.Config.Image}}' swg-project-sidecar-a-1)"
fi

list_via_rotator() {
  docker exec -u 0 swg-project-cert-rotator-1 sh -c '
    echo "== ls /certs"
    ls -la /certs 2>/dev/null || true
    echo "== ls /certs/.ca-rotate"
    ls -la /certs/.ca-rotate 2>/dev/null || echo "(missing .ca-rotate)"
    echo "== ls /certs/.ca-rotate/backup"
    ls -la /certs/.ca-rotate/backup 2>/dev/null || echo "(missing backup)"
    echo "== find ca.key*"
    find /certs -iname "*ca*.key*" -o -iname "ca.key*" 2>/dev/null
  ' 2>/dev/null || true
}

echo "== rotator listing" | tee -a "$OUT"
list_via_rotator | tee -a "$OUT"

MATCHES=0
FOUND_KEY=""
FOUND_CRT=""

check_key() {
  local host_path="$1"
  local label="$2"
  if [[ ! -e "$host_path" ]]; then
    echo "absent ${label} (${host_path})" | tee -a "$OUT"
    return 0
  fi
  local got
  got="$(docker run --rm -u 0 \
    -v "${host_path}:/k:ro" \
    --entrypoint openssl "${IMAGE}" rsa -in /k -noout -modulus 2>/dev/null || true)"
  if [[ -z "$got" ]]; then
    echo "unreadable ${label}" | tee -a "$OUT"
    return 0
  fi
  if [[ "$got" == "$WANT_MOD" ]]; then
    echo "MATCH ${label}" | tee -a "$OUT"
    MATCHES=$((MATCHES + 1))
    FOUND_KEY="$host_path"
    local sib
    sib="$(dirname "$host_path")"
    for c in ca.crt ca.crt.new "${sib}/ca.crt" "${sib}/ca.crt.new"; do
      if [[ -f "$c" ]]; then
        FOUND_CRT="$c"
        break
      fi
    done
    if [[ -f "${sib}/ca.crt" ]]; then
      FOUND_CRT="${sib}/ca.crt"
    elif [[ -f "${sib}/ca.crt.new" ]]; then
      FOUND_CRT="${sib}/ca.crt.new"
    fi
  else
    echo "other ${label}" | tee -a "$OUT"
  fi
}

echo "== modulus vs HEAD Pilot CA" | tee -a "$OUT"
check_key "${ROOT}/certs/ca.key" "live /certs/ca.key"
check_key "${ROOT}/certs/.ca-rotate/backup/ca.key" ".ca-rotate/backup/ca.key"
check_key "${ROOT}/certs/.ca-rotate/ca.key.new" ".ca-rotate/ca.key.new"
check_key "${ROOT}/certs/.ca-rotate/ca.key.promote" ".ca-rotate/ca.key.promote"

echo "== certs.bak.* siblings" | tee -a "$OUT"
shopt -s nullglob
for d in "${ROOT}/certs.bak."* "${ROOT}/../certs.bak."*; do
  [[ -d "$d" ]] || continue
  echo "bakdir ${d}" | tee -a "$OUT"
  check_key "${d}/ca.key" "bak ${d}/ca.key"
  check_key "${d}/.ca-rotate/backup/ca.key" "bak ${d}/.ca-rotate/backup/ca.key"
  check_key "${d}/.ca-rotate/ca.key.new" "bak ${d}/.ca-rotate/ca.key.new"
done
shopt -u nullglob

# Extra keys under certs whose names include ca (covers ca.key.new via find)
while IFS= read -r -d '' f; do
  case "$f" in
    "${ROOT}/certs/ca.key"|"${ROOT}/certs/.ca-rotate/backup/ca.key"|"${ROOT}/certs/.ca-rotate/ca.key.new"|"${ROOT}/certs/.ca-rotate/ca.key.promote")
      continue
      ;;
  esac
  check_key "$f" "find ${f#${ROOT}/}"
done < <(find "${ROOT}/certs" \( -iname '*ca*.key*' -o -iname 'ca.key*' \) -type f -print0 2>/dev/null || true)

if [[ -n "$FOUND_KEY" ]]; then
  echo "== copy MATCH to lab-secrets (no PEM log)" | tee -a "$OUT"
  docker run --rm -u 0 \
    -v "${FOUND_KEY}:/src.key:ro" \
    -v "${SECRETS}:/secrets" \
    --entrypoint cp "${IMAGE}" /src.key /secrets/pilot-ca.key
  chmod 600 "${SECRETS}/pilot-ca.key" || true
  if [[ -n "${FOUND_CRT}" && -f "${FOUND_CRT}" ]]; then
    docker run --rm -u 0 \
      -v "${FOUND_CRT}:/src.crt:ro" \
      -v "${SECRETS}:/secrets" \
      --entrypoint cp "${IMAGE}" /src.crt /secrets/pilot-ca.crt
    chmod 644 "${SECRETS}/pilot-ca.crt" || true
    openssl x509 -in "${SECRETS}/pilot-ca.crt" -noout -subject | tee -a "$OUT"
  else
    cp "$WANT_CRT" "${SECRETS}/pilot-ca.crt"
    chmod 644 "${SECRETS}/pilot-ca.crt"
    echo "copied git HEAD Pilot PEM as lab-secrets/pilot-ca.crt" | tee -a "$OUT"
  fi
  echo "OK MATCHES=${MATCHES} secret=${SECRETS}/pilot-ca.key" | tee -a "$OUT"
  rm -f "$WANT_CRT"
  exit 0
fi

echo "NONE MATCHES=0 (Pilot CA private key not on certs volume)" | tee -a "$OUT"
rm -f "$WANT_CRT"
exit 2
