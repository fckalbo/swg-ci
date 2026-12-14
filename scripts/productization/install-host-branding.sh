#!/usr/bin/env bash
# Idempotent Phase F host branding (GRUB, Plymouth, tty1, SSH, motd).
# Refuses to run on the lab appliance unless --i-am-a-disposable-vm and no lab marker.
# Usage: install-host-branding.sh [--i-am-a-disposable-vm] [--dry-run] [--uninstall]
#   [--root DIR] [--grub-pbkdf2-file FILE]
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
# shellcheck source=scripts/productization/lib-disposable-vm-guard.sh
source "$REPO_ROOT/scripts/productization/lib-disposable-vm-guard.sh"
BACKUP_REL="var/lib/amastan/host-branding-backup"
MARKER_INSTALLED_REL="var/lib/amastan/host-branding-installed"

DRY_RUN=0
UNINSTALL=0
DISPOSABLE_VM=0
FAKE_ROOT=""
GRUB_PBKDF2_FILE=""
CHECK_GRUB_LOCK=0

die() { printf 'install-host-branding: %s\n' "$*" >&2; exit 1; }
log() { printf 'install-host-branding: %s\n' "$*"; }

usage() {
  cat <<'EOF'
Usage: install-host-branding.sh [options]

  --i-am-a-disposable-vm   Required on a real host (not --root). Blocks if
                           /etc/amastan/lab-appliance exists.
  --dry-run                Print planned changes only; never create or modify
                           files (with or without --root).
  --uninstall              Restore backed-up files and remove branding artifacts.
  --root DIR               Stage files under DIR instead of / (offline tree for
                           tests/QA). Skips update-grub, update-initramfs, and
                           systemctl. Does not require --i-am-a-disposable-vm.
  --grub-pbkdf2-file FILE  GRUB PBKDF2 hash for boot-menu user amastan (never a
                           cleartext password): a grub.pbkdf2.sha512.* hash, e.g.
                           grub-mkpasswd-pbkdf2 output or a "password_pbkdf2
                           amastan <hash>" line. Writes /etc/grub.d/01_amastan_users
                           (0700) and marks the normal Ubuntu entries --unrestricted:
                           boot stays unattended, editing an entry, the GRUB command
                           line and every other entry need the password. Without
                           this, no boot-menu password is installed.
  --check-grub-lock        If the boot-menu lock is installed and /etc/grub.d/10_linux
                           lost --unrestricted (a grub-common update replaced the
                           conffile), put it back and run update-grub. Run by the apt
                           DPkg::Post-Invoke hook the lock installs. Root only.

Never run on the lab HA appliance. Use a disposable Ubuntu VM.
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --i-am-a-disposable-vm) DISPOSABLE_VM=1 ;;
    --dry-run) DRY_RUN=1 ;;
    --uninstall) UNINSTALL=1 ;;
    --root) shift; [[ $# -ge 1 ]] || die "--root needs a path"; FAKE_ROOT=$1 ;;
    --grub-pbkdf2-file) shift; [[ $# -ge 1 ]] || die "--grub-pbkdf2-file needs a path"; GRUB_PBKDF2_FILE=$1 ;;
    --check-grub-lock) CHECK_GRUB_LOCK=1 ;;
    -h|--help) usage; exit 0 ;;
    *) die "unknown option: $1" ;;
  esac
  shift
done

prefix() {
  if [[ -n $FAKE_ROOT ]]; then
    printf '%s/%s' "$FAKE_ROOT" "${1#/}"
  else
    printf '%s' "$1"
  fi
}

backup_once() {
  local target=$1
  local p backup_dir rel dest
  p=$(prefix "$target")
  backup_dir=$(prefix "/$BACKUP_REL")
  rel=${target#/}
  dest="$backup_dir/$rel"
  if [[ -f "${dest}.bak" || -f "${dest}.bak-absent" ]]; then
    return 0
  fi
  mkdir -p "$(dirname "$dest")"
  if [[ -e $p || -L $p ]]; then
    cp -a "$p" "${dest}.bak"
  else
    touch "${dest}.bak-absent"
  fi
}

install_mode() {
  local path=$1 mode=$2
  local p
  p=$(prefix "$path")
  [[ -e $p ]] || return 0
  chmod "$mode" "$p"
}

install_file() {
  local src=$1 dest=$2 mode=$3
  local d
  if [[ $DRY_RUN -eq 1 ]]; then
    log "dry-run: would install $dest (mode $mode)"
    return 0
  fi
  d=$(prefix "$dest")
  backup_once "$dest"
  mkdir -p "$(dirname "$d")"
  install -m "$mode" "$src" "$d"
}

GRUB_USERS_DEST="/etc/grub.d/01_amastan_users"
GRUB_LINUX="/etc/grub.d/10_linux"
GRUB_HASH=""

# The hash only; GRUB reads it from a grub.d script, never from /etc/default/grub.d
# (that directory is sourced as shell by grub-mkconfig).
read_grub_hash() {
  [[ -n $GRUB_PBKDF2_FILE ]] || return 0
  [[ -r $GRUB_PBKDF2_FILE ]] || die "grub pbkdf2 file not readable: $GRUB_PBKDF2_FILE"
  local hashes
  hashes=$(grep -oE 'grub\.pbkdf2\.sha512\.[0-9]+\.[0-9A-Fa-f]+\.[0-9A-Fa-f]+' "$GRUB_PBKDF2_FILE" | sort -u || true)
  [[ -n $hashes ]] || die "grub pbkdf2 file has no grub.pbkdf2.sha512 hash (make one with grub-mkpasswd-pbkdf2)"
  [[ $(printf '%s\n' "$hashes" | wc -l) -eq 1 ]] || die "grub pbkdf2 file holds more than one hash"
  GRUB_HASH=$hashes
}

install_grub_fragment() {
  local dest="/etc/default/grub.d/99-amastan.cfg"
  local d
  d=$(prefix "$dest")

  if [[ $DRY_RUN -eq 1 ]]; then
    log "dry-run: would write $dest"
    return 0
  fi

  backup_once "$dest"
  mkdir -p "$(dirname "$d")"
  cat "$REPO_ROOT/packaging/host/grub/99-amastan.cfg" >"$d"
  chmod 0644 "$d"
}

# Same body amastan-priv grub-password-install writes (appliance-cli/cmd/amastan-priv/live.go).
grub_users_script() {
  printf '%s\n' '#!/bin/sh' \
    '# Amastan boot-menu lock (install-host-branding.sh, amastan-priv grub-password-install).' \
    '# Mode 0700: the hash stays root-only. Normal entries are --unrestricted (10_linux).' \
    '# The superuser is set only while 10_linux keeps --unrestricted: a grub update that drops it' \
    '# must never make an unattended boot stop at the password prompt (W1-D re-review NR-1).' \
    'linux=${AMASTAN_GRUB_LINUX:-/etc/grub.d/10_linux}' \
    'if grep -qE '"'"'^CLASS="[^"]*--unrestricted'"'"' "$linux" 2>/dev/null; then' \
    "cat <<'AMASTAN_GRUB_USERS'" \
    'set superusers="amastan"' \
    "password_pbkdf2 amastan $1" \
    'AMASTAN_GRUB_USERS' \
    'else' \
    'msg="WARNING: amastan boot-menu lock suspended: $linux lost --unrestricted (grub update?); the menu is editable until install-host-branding.sh --check-grub-lock runs"' \
    'echo "$msg" >&2' \
    '${AMASTAN_GRUB_LOGGER:-logger} -t amastan-grub-lock -p auth.warning "$msg" 2>/dev/null || true' \
    'echo "# amastan: boot-menu lock suspended (10_linux lost --unrestricted)"' \
    'fi'
}

# Normal Ubuntu entries boot without a password; edit, command line and other entries
# (submenu, UEFI firmware, memtest) still need it.
mark_linux_unrestricted() {
  local p
  p=$(prefix "$GRUB_LINUX")
  [[ -f $p ]] || die "$GRUB_LINUX missing: cannot keep the normal boot unattended (--unrestricted)"
  grep -qE '^CLASS="' "$p" || die "$GRUB_LINUX has no CLASS= line: cannot add --unrestricted"
  if grep -qE '^CLASS="[^"]*--unrestricted' "$p"; then
    return 0
  fi
  if [[ $DRY_RUN -eq 1 ]]; then
    log "dry-run: would mark the normal entries in $GRUB_LINUX --unrestricted"
    return 0
  fi
  backup_once "$GRUB_LINUX"
  sed -i '0,/^CLASS="/s/^CLASS="\(.*\)"$/CLASS="\1 --unrestricted"/' "$p"
  grep -qE '^CLASS="[^"]*--unrestricted"' "$p" || die "could not add --unrestricted to $GRUB_LINUX"
}

GRUB_APT_HOOK="/etc/apt/apt.conf.d/99-amastan-grub-lock"

install_grub_users() {
  [[ -n $GRUB_HASH ]] || return 0
  mark_linux_unrestricted
  if [[ $DRY_RUN -eq 1 ]]; then
    log "dry-run: would write $GRUB_USERS_DEST (mode 0700: set superusers=amastan, password_pbkdf2 amastan)"
    log "dry-run: would write $GRUB_APT_HOOK (re-check the lock after package updates)"
    return 0
  fi
  local d h
  d=$(prefix "$GRUB_USERS_DEST")
  backup_once "$GRUB_USERS_DEST"
  mkdir -p "$(dirname "$d")"
  ( umask 077; grub_users_script "$GRUB_HASH" >"$d.tmp" )
  chmod 0700 "$d.tmp"
  mv -f "$d.tmp" "$d"
  # 10_linux is a grub-common conffile (W1-D review P3-2): after every dpkg run, put
  # --unrestricted back if an update replaced it, or every boot would wait for a password.
  h=$(prefix "$GRUB_APT_HOOK")
  backup_once "$GRUB_APT_HOOK"
  mkdir -p "$(dirname "$h")"
  cat >"$h" <<'APTHOOK'
// Amastan: keep the boot-menu lock consistent after package updates (normal boot unattended).
DPkg::Post-Invoke { "if [ -x /opt/amastan/scripts/productization/install-host-branding.sh ]; then /opt/amastan/scripts/productization/install-host-branding.sh --check-grub-lock || true; fi"; };
APTHOOK
  chmod 0644 "$h"
}

do_check_grub_lock() {
  local u p
  u=$(prefix "$GRUB_USERS_DEST")
  p=$(prefix "$GRUB_LINUX")
  if [[ ! -f $u ]]; then
    log "no boot-menu lock installed: nothing to check"
    return 0
  fi
  if grep -qE '^CLASS="[^"]*--unrestricted' "$p" 2>/dev/null; then
    log "boot-menu lock consistent"
    return 0
  fi
  log "WARNING: $GRUB_LINUX lost --unrestricted (package update?): restoring it so the normal boot stays unattended"
  mark_linux_unrestricted
  if [[ -z $FAKE_ROOT || -n ${AMASTAN_UPDATE_GRUB_CMD:-} ]]; then
    run_update_grub || die "update-grub failed after restoring --unrestricted"
  fi
  log "boot-menu lock repaired"
}

# With a hash, a failed update-grub is an error (it used to be swallowed by `|| true`).
run_update_grub() {
  local cmd=${AMASTAN_UPDATE_GRUB_CMD:-}
  if [[ -n $cmd ]]; then
    $cmd
  elif command -v update-grub >/dev/null 2>&1; then
    update-grub
  else
    grub-mkconfig -o /boot/grub/grub.cfg
  fi
}

merge_grub_cmdline() {
  local grub_default="/etc/default/grub"
  local p extra current
  p=$(prefix "$grub_default")
  extra=$(grep '^AMASTAN_GRUB_CMDLINE_EXTRA=' "$REPO_ROOT/packaging/host/grub/99-amastan.cfg" | cut -d= -f2- | tr -d '"')
  extra=${extra#\"}
  extra=${extra%\"}

  if [[ $DRY_RUN -eq 1 ]]; then
    log "dry-run: would merge GRUB_CMDLINE_LINUX_DEFAULT in $grub_default"
    return 0
  fi

  backup_once "$grub_default"
  mkdir -p "$(dirname "$p")"
  if [[ ! -f $p ]]; then
    printf '%s\n' 'GRUB_CMDLINE_LINUX_DEFAULT="quiet splash"' >"$p"
  fi

  if ! grep -q 'vt.global_cursor_default=0' "$p" 2>/dev/null; then
    current=$(grep '^GRUB_CMDLINE_LINUX_DEFAULT=' "$p" | head -1 | sed 's/^GRUB_CMDLINE_LINUX_DEFAULT=//' | tr -d '"')
    if [[ -z $current ]]; then
      current="quiet splash"
    fi
    for token in $extra; do
      if [[ " $current " != *" $token "* ]]; then
        current="$current $token"
      fi
    done
    if grep -q '^GRUB_CMDLINE_LINUX_DEFAULT=' "$p"; then
      sed -i "s|^GRUB_CMDLINE_LINUX_DEFAULT=.*|GRUB_CMDLINE_LINUX_DEFAULT=\"$current\"|" "$p"
    else
      printf 'GRUB_CMDLINE_LINUX_DEFAULT="%s"\n' "$current" >>"$p"
    fi
  fi
  chmod 0644 "$p"
}

install_plymouth() {
  local theme_dest="/usr/share/plymouth/themes/amastan"
  local src="$REPO_ROOT/packaging/host/plymouth/amastan"
  local f
  for f in amastan.plymouth amastan.script logo-mark.png; do
    install_file "$src/$f" "$theme_dest/$f" 0644
  done
  if [[ -z $FAKE_ROOT && $DRY_RUN -eq 0 ]]; then
    if command -v plymouth-set-default-theme >/dev/null 2>&1; then
      plymouth-set-default-theme -R amastan
    else
      log "plymouth-set-default-theme not found; set theme manually or on image build"
    fi
    if command -v update-initramfs >/dev/null 2>&1; then
      update-initramfs -u
    fi
  elif [[ $DRY_RUN -eq 1 ]]; then
    log "dry-run: would run plymouth-set-default-theme and update-initramfs"
  fi
}

mask_extra_getties() {
  local t unit p
  if [[ -n $FAKE_ROOT ]]; then
    for t in 2 3 4 5 6; do
      unit="/etc/systemd/system/getty@tty${t}.service.d/amastan-branding.conf"
      if [[ $DRY_RUN -eq 1 ]]; then
        log "dry-run: would write mask drop-in for getty@tty${t}.service"
        continue
      fi
      backup_once "$unit"
      p=$(prefix "$unit")
      mkdir -p "$(dirname "$p")"
      cat >"$p" <<'EOF'
[Unit]
ConditionPathExists=/nonexistent/amastan-branding-mask
EOF
      chmod 0644 "$p"
    done
    return 0
  fi
  if [[ $DRY_RUN -eq 1 ]]; then
    log "dry-run: would mask getty@tty2..tty6 via systemctl"
    return 0
  fi
  for t in 2 3 4 5 6; do
    systemctl mask "getty@tty${t}.service" 2>/dev/null || true
    systemctl disable "getty@tty${t}.service" 2>/dev/null || true
  done
}

sanitize_motd_issue() {
  local f p
  for f in /etc/issue /etc/issue.net; do
    if [[ $DRY_RUN -eq 1 ]]; then
      log "dry-run: would truncate $f"
      continue
    fi
    backup_once "$f"
    p=$(prefix "$f")
    mkdir -p "$(dirname "$p")"
    : >"$p"
    install_mode "$f" 0644
  done
  local motd_news="/etc/default/motd-news"
  if [[ $DRY_RUN -eq 1 ]]; then
    log "dry-run: would disable motd-news, chmod -x update-motd.d hooks, and mask motd-news.timer + motd-news.service"
    return 0
  fi
  backup_once "$motd_news"
  p=$(prefix "$motd_news")
  mkdir -p "$(dirname "$p")"
  if [[ -f $p ]]; then
    sed -i 's/^ENABLED=.*/ENABLED=0/' "$p" 2>/dev/null || true
  else
    printf 'ENABLED=0\n' >"$p"
  fi
  local motd_dir hook rel
  motd_dir=$(prefix "/etc/update-motd.d")
  if [[ -d $motd_dir ]]; then
    for hook in "$motd_dir"/*; do
      [[ -e $hook ]] || continue
      rel="/etc/update-motd.d/$(basename "$hook")"
      backup_once "$rel"
      chmod a-x "$hook" 2>/dev/null || true
    done
  fi
  # Mask the units that would still fire after the hooks lose +x (N4): a mask is
  # a symlink to /dev/null under etc/systemd/system, written through prefix so
  # --root image builds and dry-run stay offline (no systemctl on the build host).
  local unit target
  for unit in motd-news.timer motd-news.service; do
    target="/etc/systemd/system/${unit}"
    backup_once "$target"
    p=$(prefix "$target")
    mkdir -p "$(dirname "$p")"
    ln -sfn /dev/null "$p"
  done
}

install_sshd_banners() {
  local drop="/etc/ssh/sshd_config.d/00-amastan-banners.conf"
  if [[ $DRY_RUN -eq 1 ]]; then
    log "dry-run: would write $drop"
    return 0
  fi
  local p
  backup_once "$drop"
  p=$(prefix "$drop")
  mkdir -p "$(dirname "$p")"
  cat >"$p" <<'EOF'
# Amastan customer host — no Debian/Ubuntu SSH banners
PrintMotd no
PrintLastLog no
Banner none
DebianBanner no
EOF
  chmod 0644 "$p"
}

write_installed_marker() {
  local p
  if [[ $DRY_RUN -eq 1 ]]; then
    log "dry-run: would write install marker at /$MARKER_INSTALLED_REL"
    return 0
  fi
  p=$(prefix "/$MARKER_INSTALLED_REL")
  if [[ -s $p ]]; then
    return 0
  fi
  mkdir -p "$(dirname "$p")"
  printf 'installed\n' >"$p"
  chmod 0644 "$p"
}

preflight() {
  amastan_productization_preflight_destructive "$FAKE_ROOT" "$DISPOSABLE_VM"
}

do_uninstall() {
  local backup_root target
  backup_root=$(prefix "/$BACKUP_REL")
  if [[ ! -d $backup_root ]]; then
    die "no backup at $backup_root; nothing to uninstall"
  fi
  while IFS= read -r -d '' marker; do
    rel=${marker#"$backup_root"/}
    rel=${rel%.bak-absent}
    rel=${rel%.bak}
    target=$(prefix "/$rel")
    if [[ $marker == *.bak-absent ]]; then
      if [[ $DRY_RUN -eq 1 ]]; then
        log "dry-run: would remove $target (was absent before install)"
      else
        rm -f "$target"
      fi
    else
      if [[ $DRY_RUN -eq 1 ]]; then
        log "dry-run: would restore $target from backup"
      else
        mkdir -p "$(dirname "$target")"
        cp -a "$marker" "$target"
      fi
    fi
  done < <(find "$backup_root" \( -name '*.bak' -o -name '*.bak-absent' \) -print0 2>/dev/null)

  if [[ -z $FAKE_ROOT && $DRY_RUN -eq 0 ]]; then
    update-grub 2>/dev/null || grub-mkconfig -o /boot/grub/grub.cfg 2>/dev/null || true
    systemctl daemon-reload || true
  fi
  log "uninstall complete (restored from $backup_root)"
}

do_install() {
  read_grub_hash
  install_grub_fragment
  install_grub_users
  merge_grub_cmdline
  install_plymouth
  install_file "$REPO_ROOT/packaging/host/bin/amastan-tty1" /usr/local/bin/amastan-tty1 0755
  install_file "$REPO_ROOT/packaging/host/bin/amastan-ssh-gate" /usr/local/bin/amastan-ssh-gate 0755
  install_file "$REPO_ROOT/config/systemd/getty@tty1.service.d/amastan.conf" \
    /etc/systemd/system/getty@tty1.service.d/amastan.conf 0644
  install_file "$REPO_ROOT/config/systemd/logind.conf.d/amastan.conf" \
    /etc/systemd/logind.conf.d/amastan.conf 0644
  install_file "$REPO_ROOT/packaging/host/sshd/amastan.conf" \
    /etc/ssh/sshd_config.d/amastan.conf 0644

  sanitize_motd_issue
  install_sshd_banners
  mask_extra_getties

  if [[ -z $GRUB_PBKDF2_FILE && $DRY_RUN -eq 0 ]]; then
    log "note: no --grub-pbkdf2-file; GRUB superuser/password lines were not installed"
  elif [[ -z $GRUB_PBKDF2_FILE && $DRY_RUN -eq 1 ]]; then
    log "dry-run: would skip GRUB superuser lines (no --grub-pbkdf2-file)"
  fi

  if [[ -z $FAKE_ROOT && $DRY_RUN -eq 0 ]]; then
    if [[ -n $GRUB_HASH ]]; then
      run_update_grub || die "update-grub failed: the boot-menu password is not active"
    else
      update-grub 2>/dev/null || grub-mkconfig -o /boot/grub/grub.cfg 2>/dev/null || true
    fi
    systemctl daemon-reload || true
    systemctl restart systemd-logind.service 2>/dev/null || true
  elif [[ -z $FAKE_ROOT && $DRY_RUN -eq 1 ]]; then
    log "dry-run: would run update-grub, systemctl daemon-reload, restart systemd-logind"
  elif [[ -n $FAKE_ROOT && $DRY_RUN -eq 0 && -n $GRUB_HASH && -n ${AMASTAN_UPDATE_GRUB_CMD:-} ]]; then
    # Offline tree: update-grub is skipped unless a test names the command to run.
    run_update_grub || die "update-grub failed: the boot-menu password is not active"
  fi

  write_installed_marker
  log "install complete"
}

if [[ $CHECK_GRUB_LOCK -eq 1 ]]; then
  # Runs on the appliance from apt; not a branding install, so no disposable-VM marker.
  if [[ -n $FAKE_ROOT ]]; then
    preflight
  else
    [[ ${EUID:-0} -eq 0 ]] || die "--check-grub-lock must run as root"
    [[ ! -f /etc/amastan/lab-appliance ]] || die "refusing on the lab appliance"
  fi
  do_check_grub_lock
  exit 0
fi
preflight
if [[ $UNINSTALL -eq 1 ]]; then
  do_uninstall
else
  do_install
fi