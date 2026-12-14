#!/usr/bin/env bash
# S2 / P1-04: readonly ForceCommand must never give a shell. Runs a copy of the ForceCommand against a
# temp repo with a temp mode file (no root, no sshd). Exit 0 = all cases as expected.
set -uo pipefail
SRC="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)/ssh-appliance-force-command.sh"
T="$(mktemp -d)"; trap 'rm -rf "$T"' EXIT
mkdir -p "$T/home" "$T/root/scripts/ops" "$T/root/scripts/appliance"
git -C "$T/root" init -q && git -C "$T/root" -c user.email=t@t -c user.name=t commit -q --allow-empty -m init
printf '#!/bin/bash\necho RAN-HEALTH\n' > "$T/root/scripts/ops/health-check.sh"
printf '#!/bin/bash\necho RAN-EVIL\n' > "$T/root/scripts/appliance/apply-evil-hot.sh"
chmod +x "$T"/root/scripts/*/*.sh
echo readonly > "$T/mode"
sed -e "s#^ROOT=\"/home/swg/swg-project\"#ROOT=\"$T/root\"#" \
    -e "s#^MODE_FILE=\"/run/ai-swg/ssh-mode\"#MODE_FILE=\"$T/mode\"#" \
    -e "s#/home/swg/swg-project/scripts/\*)#$T/root/scripts/*)#" \
    -e "s#rel=\"\${rel\#/home/swg/swg-project/}\"#rel=\"\${rel\#$T/root/}\"#" "$SRC" > "$T/fc.sh"
fails=0
t() {
  local exp="$1"; shift
  local out got
  out="$(cd "$T" && HOME="$T/home" SSH_ORIGINAL_COMMAND="$*" timeout 10 bash "$T/fc.sh" 2>&1 | head -3)"
  if grep -q "not permitted" <<<"$out" || grep -q "RAN-EVIL" <<<"$out"; then got=DENY; else got=ALLOW; fi
  grep -q "RAN-EVIL" <<<"$out" && got=SHELL
  if [[ "$got" == "$exp" ]]; then echo "ok    $exp  $*"; else echo "FAIL  want $exp got $got  $*"; fails=$((fails + 1)); fi
}
t DENY  'git --version >/dev/null; ./scripts/appliance/apply-evil-hot.sh'
t DENY  'git --version; id'
t DENY  'git -c alias.x=!id x'
t DENY  'git -c core.pager=id log'
t DENY  'git checkout main'
t DENY  'git log --output=/tmp/x'
t ALLOW "git -C $T/root rev-parse HEAD"
t DENY  'docker exec swg-project-sidecar-a-1 id'
t DENY  'docker ps; id'
t DENY  'docker -H tcp://1.2.3.4 ps'
t DENY  'scp -t /home/swg/swg-project/scripts/ops/x.sh'
t DENY  'rsync --server -logDtpre.iLsfxCIvu . /home/swg/swg-project/'
t ALLOW './scripts/ops/health-check.sh'
t DENY  './scripts/appliance/apply-evil-hot.sh'
t DENY  './scripts/ops/../appliance/apply-evil-hot.sh'
t DENY  './scripts/ops/health-check.sh; ./scripts/appliance/apply-evil-hot.sh'
t DENY  'bash -c id'
t DENY  './scripts/ops/amastanctl apply-sku 25 --apply --confirm'
t DENY  "git status 'unbalanced"
[[ $fails -eq 0 ]] && echo "PASS: readonly ForceCommand" || { echo "FAIL: $fails case(s)"; exit 1; }
