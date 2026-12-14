#!/usr/bin/env bash
# export must not leave a checkout-root .env (appliance-cli tests refuse when present).
# Rule 9: full export uses a fake docker on PATH and a stub verify in a temp tree.
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
SCRIPT="$REPO_ROOT/scripts/release/export-images.sh"
DOTENV="$REPO_ROOT/.env"
ME=test_export_no_repo_dotenv

die() { printf '%s: FAIL: %s\n' "$ME" "$*" >&2; exit 1; }

STATUS_BEFORE=$(git -C "$REPO_ROOT" status --porcelain)
assert_checkout_unchanged() {
  local after
  after=$(git -C "$REPO_ROOT" status --porcelain)
  [[ $after == "$STATUS_BEFORE" ]] || die "checkout git status changed (was [$STATUS_BEFORE], now [$after])"
}

if [[ -f $DOTENV ]]; then
  die "remove $DOTENV before running this test (founders: rm -f .env)"
fi

if ! "$SCRIPT" --print >/dev/null 2>&1; then
  if command -v docker >/dev/null 2>&1; then
    die "export-images --print failed"
  fi
  "$SCRIPT" --print 2>&1 | grep -qi 'docker not installed' || die "unexpected --print failure without docker"
fi

[[ ! -f $DOTENV ]] || die "export left $DOTENV (use temp compose staging only)"

# Full export path (fake docker on PATH + stub verify) must also leave checkout clean.
if command -v docker >/dev/null 2>&1; then
  OUT=$(mktemp -d)
  SAVE_LOG=$(mktemp)
  TREE=$(mktemp -d)
  FAKE_BIN=$(mktemp -d)
  trap 'rm -rf "$OUT" "$TREE" "$FAKE_BIN"; rm -f "$SAVE_LOG"' EXIT

  # Never link the checkout's bin/: a fake docker written through that symlink dirties the tree.
  for item in "$REPO_ROOT"/*; do
    bn=$(basename "$item")
    [[ $bn == scripts || $bn == bin ]] && continue
    ln -s "$item" "$TREE/$bn"
  done
  [[ -e $REPO_ROOT/.git ]] && ln -s "$REPO_ROOT/.git" "$TREE/.git" || true
  mkdir -p "$TREE/scripts"
  for item in "$REPO_ROOT/scripts"/*; do
    bn=$(basename "$item")
    [[ $bn == release ]] && continue
    ln -s "$item" "$TREE/scripts/$bn"
  done
  mkdir -p "$TREE/scripts/release"
  for item in "$REPO_ROOT/scripts/release"/*; do
    bn=$(basename "$item")
    [[ $bn == verify-image-digests.sh ]] && continue
    ln -s "$item" "$TREE/scripts/release/$bn"
  done
  cat >"$TREE/scripts/release/verify-image-digests.sh" <<'EOF'
#!/usr/bin/env bash
exit 0
EOF
  chmod +x "$TREE/scripts/release/verify-image-digests.sh"

  REAL_DOCKER=$(command -v docker)
  cat >"$FAKE_BIN/docker" <<EOF
#!/usr/bin/env bash
set -euo pipefail
REAL_DOCKER=${REAL_DOCKER@Q}
case "\${1:-}" in
  compose) exec "\$REAL_DOCKER" "\$@" ;;
  image) [[ "\${2:-}" == inspect ]] && exit 0 ;;
  pull) exit 0 ;;
  save)
    out="" img=""
    shift || true
    while [[ \$# -gt 0 ]]; do
      case "\$1" in
        -o) out=\${2:-}; shift 2 ;;
        *) img=\$1; shift ;;
      esac
    done
    : "\${AMASTAN_EXPORT_SAVE_LOG:?}"
    printf 'save\t%s\n' "\$img" >>"\$AMASTAN_EXPORT_SAVE_LOG"
    [[ -n \$out ]] && : >"\$out"
    exit 0
    ;;
  info) exit 0 ;;
esac
exec "\$REAL_DOCKER" "\$@"
EOF
  chmod +x "$FAKE_BIN/docker"

  export AMASTAN_EXPORT_SAVE_LOG="$SAVE_LOG"
  REF=$(git -C "$REPO_ROOT" rev-parse HEAD)
  PATH="$FAKE_BIN:$PATH" "$TREE/scripts/release/export-images.sh" --ref "$REF" --output "$OUT" >/dev/null 2>&1 \
    || die "export-images run failed"
  [[ ! -f $DOTENV ]] || die "full export left $DOTENV"
  [[ ! -e $REPO_ROOT/bin/docker ]] || die "fake docker was written into the checkout at bin/docker"
fi

assert_checkout_unchanged
printf '%s: OK\n' "$ME"
