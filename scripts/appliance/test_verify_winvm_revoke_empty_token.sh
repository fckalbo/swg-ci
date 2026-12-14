#!/usr/bin/env bash
# F-179: an empty device token after enrol is a FAIL, never counted as "revoke ok".
# Also: the SSH/header path must deliver Authorization on OpenSSH stdin (not fd 3, not argv),
# admin JWT must not appear on the SSH command line, and secrets must never print.
# Self-test with fake WinRM / OpenSSH-like fake ssh; no real Windows PC.
# Must not depend on TMPDIR being /tmp (or /var/tmp) or on the caller's cwd.
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
SCRIPT="$REPO_ROOT/scripts/appliance/verify-winvm-revoke.sh"
ME=test_verify_winvm_revoke_empty_token
die() { printf '%s: FAIL: %s\n' "$ME" "$*" >&2; exit 1; }

[[ -x $SCRIPT || -f $SCRIPT ]] || die "missing $SCRIPT"

W=$(mktemp -d "${TMPDIR:-/tmp}/revoke-empty.XXXXXX")
W2=""
trap 'rm -rf "$W" ${W2:+"$W2"}' EXIT
mkdir -p "$W/bin" "$W/root/scripts/identity" "$W/root/config/jwt" "$W/root/scripts/appliance"
cp "$SCRIPT" "$W/root/scripts/appliance/verify-winvm-revoke.sh"
cat >"$W/root/scripts/identity/generate_jwt.py" <<'PY'
print("eyJhbGciOiJub25lIn0.fixture.sig")
PY
: >"$W/root/config/jwt/private.pem"

# Fake curl: honour -o/-w like real curl so sidecar_curl's head of the body file works.
cat >"$W/bin/curl" <<'EOF'
#!/usr/bin/env bash
out=""
write_fmt=""
args=()
while [[ $# -gt 0 ]]; do
  case "$1" in
    -o) out=$2; shift 2 ;;
    -w) write_fmt=$2; shift 2 ;;
    *) args+=("$1"); shift ;;
  esac
done
joined="${args[*]}"
body=""
code=200
if [[ "$joined" == *"/health"* ]]; then
  body="ok"; code=200
elif [[ "$joined" == *enrollment-codes* ]]; then
  body='{"code":"ABCD-EFGH-IJKL"}'; code=200
elif [[ "$joined" == *"/revoke"* ]]; then
  body='{}'; code=200
elif [[ "$joined" == *heartbeat* ]]; then
  body='{"detail":"unauthorized"}'; code=401
else
  body="ok"; code=200
fi
[[ -n $out ]] && printf '%s' "$body" >"$out"
[[ -n $write_fmt ]] && printf '%s' "${write_fmt//\%\{http_code\}/$code}"
exit 0
EOF
chmod +x "$W/bin/curl"

cat >"$W/bin/ping" <<'EOF'
#!/usr/bin/env bash
exit 1
EOF
chmod +x "$W/bin/ping"

cat >"$W/bin/ssh" <<'EOF'
#!/usr/bin/env bash
echo "ssh must not run in empty-token self-test: $*" >&2
exit 97
EOF
chmod +x "$W/bin/ssh"

# Fake WinRM python: enrol markers with an empty device token (DPAPI case).
# import winrm probe succeeds; other -c helpers use real python; "-" stdin scripts are faked.
# Token-output path is whatever mktemp wrote (any absolute path under TMPDIR — not only /tmp).
cat >"$W/bin/python3" <<'EOF'
#!/usr/bin/env bash
if [[ "${1:-}" == "-c" ]]; then
  if [[ "${2:-}" == *import\ winrm* || "${2:-}" == "import winrm" ]]; then
    exit 0
  fi
  exec /usr/bin/python3 "$@"
fi
if [[ "${1:-}" == "-" ]]; then
  shift || true
  # Optional leading token-output path (absolute temp file) used by the fixed script.
  token_out=""
  if [[ "${1:-}" == /* ]]; then
    token_out=$1
    shift || true
  fi
  cat >/dev/null
  if [[ -n $token_out ]]; then
    : >"$token_out"
    chmod 600 "$token_out" 2>/dev/null || true
    printf 'DEVICE_ID=dev-empty-token\n'
    printf 'PARSED_DEVICE_ID=dev-empty-token\n'
    exit 0
  fi
  # Pre-fix / current script: markers on stdout (empty TOKEN value).
  printf 'DEVICE_ID=dev-empty-token\n'
  printf 'DEVICE_TOKEN=\n'
  printf 'PARSED_DEVICE_ID=dev-empty-token\n'
  printf 'PARSED_DEVICE_TOKEN=\n'
  exit 0
fi
exec /usr/bin/python3 "$@"
EOF
chmod +x "$W/bin/python3"
cp "$W/bin/python3" "$W/bin/python"

export PATH="$W/bin:/usr/bin:/bin"
export WINRM_PYTHON="$W/bin/python3"
export SIDECAR_URL="http://127.0.0.1:8010"
export WINVM01_IP="127.0.0.1"
export SWG_APPLIANCE="127.0.0.1"
export PILOT_LAN_PORT="8010"
unset SWG_LAB_IP || true

out=$(mktemp "${TMPDIR:-/tmp}/revoke-empty-out.XXXXXX")
set +e
bash "$W/root/scripts/appliance/verify-winvm-revoke.sh" >"$out" 2>&1
rc=$?
set -e

[[ $rc -ne 0 ]] || {
  sed 's/^/    /' "$out" >&2
  die "verify-winvm-revoke exited 0 with an empty device token"
}
grep -qiE 'empty.*token|token.*empty|FAIL:.*token|no device.token' "$out" || {
  sed 's/^/    /' "$out" >&2
  die "failure did not name the empty token"
}
grep -qiE 'PASS:.*revoke ok' "$out" && {
  sed 's/^/    /' "$out" >&2
  die "script claimed revoke ok with an empty token"
}

# ---------------------------------------------------------------------------
# SSH / header path (OpenSSH-like): bearer only on remote stdin; never on argv,
# never via fd 3, never on stdout/stderr, and only in mode-0600 files.
# ---------------------------------------------------------------------------
SECRET_TOKEN='r3-test-device-token-DO-NOT-LEAK'
ADMIN_JWT='eyJhbGciOiJub25lIn0.fixture.sig'
W2=$(mktemp -d "${TMPDIR:-/tmp}/revoke-ssh.XXXXXX")
mkdir -p "$W2/bin" "$W2/root/scripts/identity" "$W2/root/config/jwt" "$W2/root/scripts/appliance" "$W2/ssh-calls"
# Create the ssh log before any fake ssh runs: `wc -l <missing` prints a shell error and,
# under inherited errexit (SHELLOPTS), can abort the fake before it records a call.
: >"$W2/ssh.log"
chmod 600 "$W2/ssh.log"
cp "$SCRIPT" "$W2/root/scripts/appliance/verify-winvm-revoke.sh"
cat >"$W2/root/scripts/identity/generate_jwt.py" <<EOF
print("$ADMIN_JWT")
EOF
: >"$W2/root/config/jwt/private.pem"

# Local SIDECAR / pilot health fail → script uses SSH for sidecar_curl and for API heartbeat.
cat >"$W2/bin/curl" <<'EOF'
#!/usr/bin/env bash
out=""
write_fmt=""
args=()
while [[ $# -gt 0 ]]; do
  case "$1" in
    -o) out=$2; shift 2 ;;
    -w) write_fmt=$2; shift 2 ;;
    -H) shift 2 ;;
    *) args+=("$1"); shift ;;
  esac
done
joined="${args[*]}"
if [[ "$joined" == *"/health"* ]]; then
  exit 7
fi
body="ok"; code=200
[[ -n $out ]] && printf '%s' "$body" >"$out"
[[ -n $write_fmt ]] && printf '%s' "${write_fmt//\%\{http_code\}/$code}"
exit 0
EOF
chmod +x "$W2/bin/curl"

cat >"$W2/bin/ping" <<'EOF'
#!/usr/bin/env bash
exit 1
EOF
chmod +x "$W2/bin/ping"

# Fake ssh: OpenSSH-like — stdin forwarded, no extra file descriptors (ignore fd 3).
# Paths are absolute (baked from W2); log file already exists so line-count never opens missing.
cat >"$W2/bin/ssh" <<EOF
#!/usr/bin/env bash
log="$W2/ssh.log"
call_n=\$(( \$(wc -l <"\$log") + 1 ))
stdin_log="$W2/ssh-calls/stdin.\$call_n"
argv_log="$W2/ssh-calls/argv.\$call_n"
printf 'SSH_ARGS:%s\n' "\$*" >>"\$log"
printf '%s\n' "\$*" >"\$argv_log"
# Record each argv element one per line for exact secret scans.
: >"$W2/ssh-calls/argv-elems.\$call_n"
for a in "\$@"; do
  printf '%s\n' "\$a" >>"$W2/ssh-calls/argv-elems.\$call_n"
done
# OpenSSH forwards only stdin — never consume /proc/self/fd/3.
cat >"\$stdin_log" 2>/dev/null || : >"\$stdin_log"
chmod 600 "\$stdin_log" 2>/dev/null || true
stdin_blob=\$(cat "\$stdin_log" 2>/dev/null || true)
args_joined="\$*"

# Reject product paths that rely on fd 3 (real OpenSSH does not forward it).
if [[ "\$stdin_blob" == *'<&3'* || "\$stdin_blob" == *'cat <&3'* || "\$args_joined" == *'<&3'* ]]; then
  printf 'FD3_ATTEMPT=1\n' >>"\$log"
  # Mimic remote set -e failure when cat <&3 has no fd: no 3-digit status on stdout.
  exit 1
fi

# mint_admin_jwt over SSH
if [[ "\$args_joined" == *generate_jwt* ]]; then
  printf '%s\n' '$ADMIN_JWT'
  exit 0
fi

# Parse method/path from argv: either "bash -s -- method path …" or bash -c … method path body
method=""; path=""
take=0; idx=0
for a in "\$@"; do
  if [[ \$a == -- ]]; then take=1; idx=0; continue; fi
  if [[ \$take -eq 1 ]]; then
    idx=\$((idx+1))
    case \$idx in
      1) method=\$a ;;
      2) path=\$a ;;
    esac
  fi
done
# bash -c '…' [bash_name] method path body_b64  — method/path are trailing args
if [[ -z \$path ]]; then
  # Heuristic: look for path-like args among argv
  for a in "\$@"; do
    case "\$a" in
      /admin/*|/pilot/*)
        path=\$a
        ;;
      POST|GET|PUT|DELETE|PATCH)
        method=\$a
        ;;
    esac
  done
fi

# sidecar_curl remote: enrolment / revoke. Auth must arrive on stdin (header file), not argv.
if [[ "\$path" == *enrollment-codes* || "\$stdin_blob" == *enrollment-codes* || "\$args_joined" == *enrollment-codes* ]]; then
  if [[ "\$stdin_blob" == Authorization:\ Bearer\ * ]]; then
    printf 'GOT_ADMIN_HDR=1\n' >>"\$log"
    printf '%s\n' "\$stdin_blob" >"$W2/remote.admin.hdr"
    chmod 600 "$W2/remote.admin.hdr"
  fi
  printf '200\n{"code":"ABCD-EFGH-IJKL"}\n'
  exit 0
fi
if [[ "\$path" == *"/revoke"* || "\$stdin_blob" == *"/revoke"* || "\$args_joined" == *"/revoke"* ]]; then
  if [[ "\$stdin_blob" == Authorization:\ Bearer\ * ]]; then
    printf 'GOT_ADMIN_HDR=1\n' >>"\$log"
    printf '%s\n' "\$stdin_blob" >"$W2/remote.admin.hdr"
    chmod 600 "$W2/remote.admin.hdr"
  fi
  printf '200\n{}\n'
  exit 0
fi

# Device-token heartbeat: OpenSSH path is header-only on stdin (ssh host '… cat >hdr …' <hdrfile).
if [[ "\$stdin_blob" == Authorization:\ Bearer\ * ]]; then
  printf 'GOT_HEADER=1\n' >>"\$log"
  printf 'STDIN_HEADER=1\n' >>"\$log"
  printf '%s\n' "\$stdin_blob" >"$W2/remote.hdr"
  chmod 600 "$W2/remote.hdr"
  printf '401'
  exit 0
fi

# Remote script that mentions heartbeat but has no bearer on stdin → no secret channel.
if [[ "\$stdin_blob" == *pilot/heartbeat* || "\$args_joined" == *pilot/heartbeat* ]]; then
  printf 'MISSING_HEADER\n' >>"\$log"
  exit 1
fi

printf '200\nok\n'
exit 0
EOF
chmod +x "$W2/bin/ssh"

# Python fake: write the device token only to the 0600 path; never print it.
# Accept any absolute token path (mktemp under TMPDIR — host uses a long non-/tmp TMPDIR).
cat >"$W2/bin/python3" <<EOF
#!/usr/bin/env bash
if [[ "\${1:-}" == "-c" ]]; then
  if [[ "\${2:-}" == *import\\ winrm* || "\${2:-}" == "import winrm" ]]; then
    exit 0
  fi
  exec /usr/bin/python3 "\$@"
fi
if [[ "\${1:-}" == "-" ]]; then
  shift || true
  token_out=""
  if [[ "\${1:-}" == /* ]]; then
    token_out=\$1
    shift || true
  fi
  cat >/dev/null
  # Heartbeat-after-revoke WinRM block: ip user pw only (3 args), no token path.
  if [[ -z \$token_out && \$# -le 3 ]]; then
    printf 'EXIT=1\n'
    exit 0
  fi
  if [[ -n \$token_out ]]; then
    printf '%s' "$SECRET_TOKEN" >"\$token_out"
    chmod 600 "\$token_out"
    printf 'DEVICE_ID=dev-ssh-path\n'
    printf 'PARSED_DEVICE_ID=dev-ssh-path\n'
    exit 0
  fi
  printf 'DEVICE_ID=dev-ssh-path\n'
  printf 'EMPTY_TOKEN=1\n'
  exit 4
fi
exec /usr/bin/python3 "\$@"
EOF
chmod +x "$W2/bin/python3"
cp "$W2/bin/python3" "$W2/bin/python"

export PATH="$W2/bin:/usr/bin:/bin"
export WINRM_PYTHON="$W2/bin/python3"
export SIDECAR_URL="http://127.0.0.1:8010"
export WINVM01_IP="127.0.0.1"
export SWG_APPLIANCE="192.168.122.79"
export PILOT_LAN_PORT="8010"
unset SWG_LAB_IP || true

out2=$(mktemp "${TMPDIR:-/tmp}/revoke-ssh-out.XXXXXX")
set +e
bash "$W2/root/scripts/appliance/verify-winvm-revoke.sh" >"$out2" 2>&1
rc2=$?
set -e

if grep -F "$SECRET_TOKEN" "$out2" >/dev/null; then
  sed 's/^/    /' "$out2" >&2
  die "device token string appeared on stdout/stderr of verify-winvm-revoke"
fi
if grep -F "$ADMIN_JWT" "$out2" >/dev/null; then
  sed 's/^/    /' "$out2" >&2
  die "admin JWT appeared on stdout/stderr of verify-winvm-revoke"
fi
if grep -qE 'DEVICE_TOKEN=|PARSED_DEVICE_TOKEN=' "$out2"; then
  sed 's/^/    /' "$out2" >&2
  die "verify-winvm-revoke still prints DEVICE_TOKEN=/PARSED_DEVICE_TOKEN= markers"
fi

# P1: no fd-3 attempt (OpenSSH does not forward it).
if grep -q 'FD3_ATTEMPT=1' "$W2/ssh.log" 2>/dev/null; then
  sed 's/^/    /' "$W2/ssh.log" >&2
  die "product still attempted fd-3 header delivery (not OpenSSH-compatible)"
fi

# P1: device Authorization header must arrive on stdin only.
if [[ ! -f $W2/remote.hdr ]] || ! grep -q "Authorization: Bearer ${SECRET_TOKEN}" "$W2/remote.hdr"; then
  echo "--- verify output ---" >&2
  sed 's/^/    /' "$out2" >&2
  echo "--- ssh log ---" >&2
  sed 's/^/    /' "$W2/ssh.log" 2>/dev/null >&2 || true
  die "remote side did not receive Authorization header with the device token on stdin"
fi
grep -q 'STDIN_HEADER=1' "$W2/ssh.log" || {
  sed 's/^/    /' "$W2/ssh.log" >&2
  die "device Authorization header was not delivered on ssh stdin"
}

# Device token must never appear in fake ssh argv.
if grep -Fr "$SECRET_TOKEN" "$W2/ssh-calls"/argv* 2>/dev/null; then
  die "device token appeared in fake ssh argv"
fi

# P3: admin JWT must never appear in fake ssh argv (sidecar_curl / mint path args).
if grep -Fr "$ADMIN_JWT" "$W2/ssh-calls"/argv* 2>/dev/null; then
  echo "--- ssh argv dumps ---" >&2
  grep -Frn "$ADMIN_JWT" "$W2/ssh-calls" >&2 || true
  die "admin JWT appeared in fake ssh argv (bearer must use stdin or a 0600 remote file)"
fi

# Device token may only remain in mode-0600 files (exclude harness stubs under bin/).
while IFS= read -r -d '' f; do
  case "$f" in
    "$W2"/bin/*) continue ;;
  esac
  if grep -Fq "$SECRET_TOKEN" "$f" 2>/dev/null; then
    mode=$(stat -c '%a' "$f" 2>/dev/null || stat -f '%OLp' "$f")
    [[ "$mode" == "600" ]] || die "device token found in non-0600 file $f (mode=$mode)"
  fi
done < <(find "$W2" -type f -print0 2>/dev/null)

[[ $rc2 -eq 0 ]] || {
  sed 's/^/    /' "$out2" >&2
  die "verify-winvm-revoke SSH path exited $rc2 (want 0 after revoke→401)"
}
grep -qiE 'PASS:.*revoke ok' "$out2" || {
  sed 's/^/    /' "$out2" >&2
  die "SSH path did not report revoke ok"
}

printf '%s: OK\n' "$ME"
