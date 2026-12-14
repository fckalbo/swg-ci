#!/usr/bin/env bash
# Ensure ~/bin (git-lfs, etc.) is on PATH for interactive and non-interactive shells.
set -euo pipefail

mark() {
  local file="$1"
  local line="$2"
  grep -Fq "$line" "$file" 2>/dev/null || echo "$line" >> "$file"
}

mark "$HOME/.profile" 'if [ -d "$HOME/bin" ] ; then PATH="$HOME/bin:$PATH"; export PATH; fi'

# Default SWG_HOME when unset (non-interactive SSH, cron)
bashrc="$HOME/.bashrc"
mark "$bashrc" 'export SWG_HOME="${SWG_HOME:-$HOME}"'
mark "$bashrc" 'export PATH="$HOME/bin:${SWG_HOME}/bin:$HOME/.local/bin:$PATH"'

echo "ensure-appliance-path: updated ~/.profile and ~/.bashrc"
