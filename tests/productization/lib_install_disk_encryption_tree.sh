# shellcheck shell=bash
# Shim — production helper lives in scripts/productization/.
_LIB_INSTALL_DISK_SHIM_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
# shellcheck source=scripts/productization/lib-install-disk-encryption-tree.sh
source "$_LIB_INSTALL_DISK_SHIM_ROOT/scripts/productization/lib-install-disk-encryption-tree.sh"
unset _LIB_INSTALL_DISK_SHIM_ROOT