#!/usr/bin/env bash
# W2-PF16 / proof attempt 5 finding 28: every shipped unit that is conditioned on
# Setup's marker and enabled at image build must be started again after Setup
# without a reboot. systemd evaluates ConditionPathExists once at the start
# attempt; if Setup has not run yet the unit is skipped and stays inactive until
# something starts it (or the box reboots). amastan-ca-activated.path had that
# gap: enabled, ConditionPathExists=/etc/amastan/setup.done, WantedBy=multi-user,
# nothing started it after Setup wrote the marker.
#
# A unit is OK when one of:
#   - its condition is the stack's OR form (setup.done | /run/amastan/setup-stack-start)
#     and amastan-stack.service Wants=/Requires=/Upholds= it (first Setup pulls it in);
#   - amastan-stack.service Wants=/Requires=/Upholds= it (and Setup has written setup.done
#     before a later stack start, or the OR form covers the first start);
#   - amastan-stack-up, setup-finish (appliance-cli) or an ExecStartPost on the stack
#     runs systemctl start <unit>;
#   - it is a oneshot .service that is not enabled itself, and a timer/path that is
#     started after Setup starts it (the companion must itself pass this test, or
#     stack-up/setup-finish must start the oneshot).
set -euo pipefail
REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
cd "$REPO_ROOT"
die() { printf 'test_setup_done_unit_starters: %s\n' "$*" >&2; exit 1; }
pass() { printf 'PASS: %s\n' "$*"; }

UNIT_DIRS=(
  packaging/image/files
  packaging/host/firewall
  packaging/host/systemd
  config/systemd
)
INSTALL_SCRIPTS=(
  packaging/image/scripts/01-install-amastan-host.sh
  scripts/runtime/install-amastan-selftest-systemd.sh
)
STACK_UNIT=packaging/image/files/amastan-stack.service
STACK_UP=packaging/image/files/amastan-stack-up
SETUP_FINISH_GO=(
  appliance-cli/cmd/amastan-priv/stack_live.go
  appliance-cli/cmd/amastan-priv/live.go
)

[[ -f $STACK_UNIT ]] || die "missing $STACK_UNIT"
[[ -f $STACK_UP ]] || die "missing $STACK_UP"

# Collect unit files that mention a setup.done ConditionPathExists (positive).
mapfile -t conditioned < <(
  for d in "${UNIT_DIRS[@]}"; do
    [[ -d $d ]] || continue
    grep -lE '^ConditionPathExists=\|?/?(etc|var/lib|run|opt)/amastan/setup\.done' \
      "$d"/*.service "$d"/*.path "$d"/*.timer 2>/dev/null || true
  done | sort -u
)
((${#conditioned[@]} > 0)) || die "no unit mentions setup.done; the scanner is wrong"

enabled_at_build() {
  local unit="$1" base
  base=$(basename "$unit")
  # Direct enable of this exact unit name in an image/host install script.
  local s line
  for s in "${INSTALL_SCRIPTS[@]}"; do
    [[ -f $s ]] || continue
    while IFS= read -r line; do
      # shellcheck disable=SC2076
      [[ $line == *"systemctl enable"* ]] || continue
      # Token-match the exact unit basename (path vs service vs timer).
      for tok in $line; do
        [[ $tok == "$base" ]] && return 0
      done
    done <"$s"
  done
  # WantedBy=multi-user or timers means enable installs a wants symlink.
  if grep -qE '^WantedBy=(multi-user\.target|timers\.target)' "$unit"; then
    return 0
  fi
  return 1
}

has_or_setup_start_marker() {
  local unit="$1"
  grep -qE '^ConditionPathExists=\|/etc/amastan/setup\.done' "$unit" \
    && grep -qE '^ConditionPathExists=\|/run/amastan/setup-stack-start' "$unit"
}

stack_pulls() {
  local base="$1"
  grep -Eq "^(Wants|Requires|Upholds)=.*${base//./\\.}" "$STACK_UNIT"
}

stack_exec_starts() {
  local base="$1"
  grep -Eq "ExecStart(Pre|Post)=.*systemctl .*start .*${base//./\\.}" "$STACK_UNIT"
}

stack_up_starts() {
  local base="$1" name=${1%.*}
  grep -Eq "systemctl start[[:space:]].*${base//./\\.}|systemctl start[[:space:]].*${name}\\.service" "$STACK_UP"
}

setup_finish_starts() {
  local base="$1" name=${1%.*} f
  for f in "${SETUP_FINISH_GO[@]}"; do
    [[ -f $f ]] || continue
    if grep -Eq "systemctl.*start.*${base//./\\.}|systemctl.*start.*${name}\\.(path|service|timer)|\"start\", \"${base//./\\.}\"|\"start\", \"${name}\\.(path|service)\"" "$f"; then
      return 0
    fi
  done
  return 1
}

# A oneshot/service started by a companion path/timer or by stack-up after Setup.
companion_starts_after_setup() {
  local unit="$1" base name dir companion
  base=$(basename "$unit")
  name=${base%.*}
  dir=$(dirname "$unit")
  if stack_up_starts "$base"; then
    return 0
  fi
  # Path/timer that starts this service: the companion's own gap is reported separately;
  # the oneshot is not "enabled and skipped at boot" on its own.
  for companion in "$dir/$name.timer" "$dir/$name.path" \
      "config/systemd/$name.timer" "config/systemd/$name.path"; do
    [[ -f $companion ]] || continue
    if grep -qE "^Unit=${base//./\\.}$" "$companion"; then
      return 0
    fi
    # Timers default Unit= to the matching .service name when Unit= is omitted.
    if [[ $companion == *.timer ]] && ! grep -qE '^Unit=' "$companion"; then
      return 0
    fi
  done
  return 1
}

unit_has_post_setup_starter() {
  local unit="$1" base
  base=$(basename "$unit")
  if has_or_setup_start_marker "$unit" && stack_pulls "$base"; then
    return 0
  fi
  if stack_pulls "$base" || stack_exec_starts "$base" || stack_up_starts "$base" || setup_finish_starts "$base"; then
    return 0
  fi
  # Non-enabled oneshots may rely on a companion (timer/path) or stack-up.
  if ! enabled_at_build "$unit" && companion_starts_after_setup "$unit"; then
    return 0
  fi
  return 1
}

echo "Units conditioned on setup.done:"
gaps=()
for unit in "${conditioned[@]}"; do
  base=$(basename "$unit")
  cond=$(grep -E '^ConditionPathExists=.*setup\.done' "$unit" | tr '\n' ' ')
  enabled=no
  enabled_at_build "$unit" && enabled=yes
  starter=missing
  if unit_has_post_setup_starter "$unit"; then
    starter=ok
  fi
  printf '  %s  enabled_at_build=%s  starter=%s  (%s)\n' "$unit" "$enabled" "$starter" "$cond"
  # Gap: enabled at build (or a path unit that must stay active) with a hard
  # setup.done condition and no post-Setup starter.
  if [[ $enabled == yes && $starter == missing ]]; then
    gaps+=("$unit")
  fi
  # Path units that watch for events must be active after Setup even if somehow
  # not "enabled" in the WantedBy sense — still require a starter when conditioned.
  if [[ $unit == *.path && $starter == missing ]]; then
    [[ " ${gaps[*]} " == *" $unit "* ]] || gaps+=("$unit")
  fi
done

if ((${#gaps[@]} > 0)); then
  printf '\n' >&2
  die "units conditioned on setup.done with no post-Setup starter (finding 28 class): ${gaps[*]}"
fi

pass "every setup.done-conditioned shipped unit has a post-Setup starter"
echo "test_setup_done_unit_starters: OK"
