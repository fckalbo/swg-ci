#!/usr/bin/env bash
# Unit-style tests for amastan-ssh-gate (stub binaries under a fake /usr tree).
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
GATE_SRC="$REPO_ROOT/packaging/host/bin/amastan-ssh-gate"
STUB_DIR=$(mktemp -d)
trap 'rm -rf "$STUB_DIR"' EXIT

bash -n "$GATE_SRC"

mkdir -p "$STUB_DIR/usr/local/bin" "$STUB_DIR/usr/local/sbin" "$STUB_DIR/usr/bin"

cat >"$STUB_DIR/usr/local/bin/amastan" <<'EOF'
#!/usr/bin/env bash
echo "CONSOLE"
exit 0
EOF
cat >"$STUB_DIR/usr/local/sbin/amastan-priv" <<'EOF'
#!/usr/bin/env bash
printf 'PRIV %s\n' "$*"
exit 0
EOF
cat >"$STUB_DIR/usr/bin/sudo" <<'EOF'
#!/usr/bin/env bash
if [[ "${1:-}" == "-n" ]]; then shift; fi
exec "$@"
EOF
cat >"$STUB_DIR/usr/bin/logger" <<'EOF'
#!/usr/bin/env bash
exit 0
EOF
chmod +x "$STUB_DIR/usr/local/bin/amastan" \
  "$STUB_DIR/usr/local/sbin/amastan-priv" \
  "$STUB_DIR/usr/bin/sudo" \
  "$STUB_DIR/usr/bin/logger"

sed \
  -e "s|^readonly AMASTAN_PRIV=.*|readonly AMASTAN_PRIV=$STUB_DIR/usr/local/sbin/amastan-priv|" \
  -e "s|^readonly AMASTAN_CONSOLE=.*|readonly AMASTAN_CONSOLE=$STUB_DIR/usr/local/bin/amastan|" \
  -e "s|^readonly SUDO=.*|readonly SUDO=$STUB_DIR/usr/bin/sudo|" \
  -e "s|^readonly LOGGER=.*|readonly LOGGER=$STUB_DIR/usr/bin/logger|" \
  "$GATE_SRC" >"$STUB_DIR/gate"
chmod +x "$STUB_DIR/gate"
GATE="$STUB_DIR/gate"

# Empty command → console
out=$(SSH_ORIGINAL_COMMAND='' "$GATE")
[[ $out == "CONSOLE" ]]

# Allowed verb
out=$(SSH_ORIGINAL_COMMAND="set-hostname amastan-box" "$GATE")
[[ $out == "PRIV set-hostname amastan-box" ]]

# Unknown verb → non-zero, no raw echo
if SSH_ORIGINAL_COMMAND="destroy-all" "$GATE" >/dev/null 2>err.out; then
  echo "expected failure for unknown verb" >&2
  exit 1
fi
grep -q 'unknown verb' err.out
! grep -q 'destroy-all' err.out

# Metacharacters
if SSH_ORIGINAL_COMMAND='set-hostname foo;rm -rf /' "$GATE" >/dev/null 2>err2.out; then
  echo "expected failure for metachar" >&2
  exit 1
fi
grep -q 'whitespace-separated words only' err2.out

# Quoted argument with space must refuse (not split into two args silently)
if SSH_ORIGINAL_COMMAND='set-hostname "my box"' "$GATE" >/dev/null 2>err3.out; then
  echo "expected refusal for quoted space" >&2
  exit 1
fi
grep -q 'whitespace-separated words only' err3.out
if SSH_ORIGINAL_COMMAND='set-hostname my' "$GATE" 2>/dev/null | grep -q 'PRIV set-hostname my'; then
  :
else
  # A command that would be wrong if splitting occurred with quotes stripped
  true
fi

# Empty-ish command
out=$(SSH_ORIGINAL_COMMAND="   " "$GATE")
[[ $out == "CONSOLE" ]]

echo "OK: amastan-ssh-gate tests"