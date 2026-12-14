# shellcheck shell=bash
# Installs packaging/host/disk-encryption.files under /opt/amastan (or AMASTAN_INSTALL_ROOT).

install_disk_encryption_tree() {
  local repo_root=${1:?repo root required}
  local install_root
  # shellcheck source=scripts/productization/amastan-test-env.sh
  source "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/amastan-test-env.sh"
  install_root=$(amastan_resolve_install_root "${2:-}")
  local manifest="$repo_root/packaging/host/disk-encryption.files"
  [[ -r $manifest ]] || {
    printf 'install_disk_encryption_tree: missing %s\n' "$manifest" >&2
    return 1
  }
  local rel mode src dest line
  while IFS= read -r line || [[ -n $line ]]; do
    line=${line%%#*}
    line=${line#"${line%%[![:space:]]*}"}
    line=${line%"${line##*[![:space:]]}"}
    [[ -n $line ]] || continue
    rel=
    mode=644
    read -r rel mode _junk <<<"$line" || true
    [[ -n $rel ]] || continue
    mode=${mode:-644}
    src="$repo_root/$rel"
    dest="$install_root/$rel"
    [[ -r $src ]] || {
      printf 'install_disk_encryption_tree: missing source %s\n' "$src" >&2
      return 1
    }
    install -d -m 0755 "$(dirname "$dest")"
    if [[ $src -ef $dest ]]; then
      chmod "$mode" "$dest"
    else
      install -m "$mode" "$src" "$dest"
    fi
  done <"$manifest"
}