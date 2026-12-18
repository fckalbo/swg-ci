#!/usr/bin/env bash
# W4-HW-b/c (proof36): an OVA imported as it is must not start below the pack's minimum in Setup. The Community
# OVA was exported with 4 vCPUs (export-appliance-formats.sh default) while Setup's Community minimum is 6 CPU
# (appliance-cli/internal/setup/pack.go; AssessFit fails below it). build-qcow2.sh now passes each edition's
# CPU minimum to the export; this test pins it to pack.go, and checks the OVA memory default is at least each
# edition's RAM floor.
set -euo pipefail
REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
python3 - "$REPO_ROOT" <<'PY'
import re
import sys
from pathlib import Path

root = Path(sys.argv[1])
ME = "test_ova_pack_cpus"


def fail(msg: str) -> None:
    raise SystemExit(f"{ME}: FAIL: {msg}")


pack_go = (root / "appliance-cli/internal/setup/pack.go").read_text()
build = (root / "scripts/productization/image/build-qcow2.sh").read_text()
export = (root / "scripts/productization/image/export-appliance-formats.sh").read_text()

body = build.split("resolve_edition() {", 1)[1].split("\n}\n", 1)[0]
mem_default = re.search(r'AMASTAN_OVF_MEMORY_MB="\$\{AMASTAN_OVF_MEMORY_MB:-(\d+)\}"', export)
if not mem_default:
    fail("cannot read the OVA memory default in export-appliance-formats.sh")
for edition, const in (("lite", "PackCommunityLite"), ("community", "PackCommunityStandard")):
    m = re.search(r"\{" + const + r', "[^"]*", "[^"]*", (\d+), (\d+),', pack_go)
    if not m:
        fail(f"cannot read {const} in pack.go")
    min_cpu, min_ram = int(m.group(1)), int(m.group(2))
    case = re.search(r"\n\s*" + edition + r"\)\n(.*?);;", body, re.S)
    if not case:
        fail(f"no '{edition})' branch in build-qcow2.sh resolve_edition")
    cpus = re.search(r"\bOVF_CPUS=(\d+)\b", case.group(1))
    if not cpus:
        fail(f"build-qcow2.sh sets no OVF_CPUS for {edition}")
    if int(cpus.group(1)) < min_cpu:
        fail(f"{edition} OVA gets {cpus.group(1)} vCPUs, Setup's minimum is {min_cpu}")
    if int(mem_default.group(1)) < min_ram * 1024:
        fail(f"OVA memory default {mem_default.group(1)} MB is below {edition}'s {min_ram} GiB floor")
    print(f"{ME}: OK: {edition} OVA {cpus.group(1)} vCPUs (minimum {min_cpu}), {mem_default.group(1)} MB (floor {min_ram} GiB)")
if not re.search(r'AMASTAN_OVF_CPUS=\$\{AMASTAN_OVF_CPUS:-\$OVF_CPUS\} "\$EXPORT_FMTS"', build):
    fail("build-qcow2.sh does not pass OVF_CPUS to export-appliance-formats.sh")
print(f"{ME}: OK")
PY
