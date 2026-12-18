#!/usr/bin/env bash
# Pack memory budget (proof35). Two promises, checked against the files the appliance reads:
#
# 1. The sidecar and Community's ClamAV get the memory they were measured to need. At 1536m the
#    kernel OOM-killed a sidecar gunicorn worker about every 30 s (diag24, Lite) and during a backup
#    of the box's ~1.09M list entries (Community round 2: nginx 502); unconstrained, the sidecar
#    peaked at 2016 MiB through a backup create + restore (diag25). ClamAV peaked at 1150 MiB with
#    concurrent reload off. Floors: sidecar >= peak +14% (2304m, the Community ruling; Lite takes the
#    +30% rule, 2688m), ClamAV >= its peak +30%.
# 2. The website's System requirements (cap_sys_ram_d): Lite at 12 GiB and Community at 16 GiB each
#    give 1 secure-browser session. Goblin admits sessions from MemTotal minus the committed gateway
#    reserve (load_gateway_reserve_mib; generated from the compose render with the SKU limits) minus
#    its own reserve, 2560 MiB each; MemTotal of a VM is ~97.5% of its RAM (15986 of 16384 MiB
#    on the proof VM). Both SSO states must leave 1 session at the pack's RAM floor (setup/pack.go).
set -euo pipefail
REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
python3 - "$REPO_ROOT" <<'PY'
import json, math, re, sys
from pathlib import Path

root = Path(sys.argv[1])
sys.path.insert(0, str(root / "scripts/goblin"))
from max_sessions import effective_max_sessions  # noqa: E402
from pack_memory_budget import load_gateway_reserve_mib  # noqa: E402

ME = "test_pack_memory_budget"
MEMTOTAL_SHARE = 0.975  # measured 15986 / 16384 MiB on the proof VM
SIDECAR_PEAK_MIB = 2016  # diag25: cgroup memory.peak through a backup create + restore
CLAMAV_PEAK_MIB = 1150  # diag25: ClamAV peak, concurrent reload off


def fail(msg: str) -> None:
    raise SystemExit(f"{ME}: FAIL: {msg}")


def mib(v: str) -> int:
    m = re.fullmatch(r"(\d+)([kmg])", v.strip().lower())
    if not m:
        fail(f"cannot read memory limit {v!r}")
    return int(m.group(1)) * {"k": 1, "m": 1024, "g": 1024 * 1024}[m.group(2)] // 1024


def sku(env_file: str) -> dict[str, str]:
    out = {}
    for line in (root / "config/sku" / env_file).read_text().splitlines():
        k, sep, v = line.strip().partition("=")
        if sep:
            out[k] = v.strip().strip("'\"")
    return out


table = json.loads((root / "config/packs/memory-limits.json").read_text())
if table["lite"]["sidecar-a"]["peak_mib"] != SIDECAR_PEAK_MIB:
    fail("memory-limits.json sidecar-a peak is not the measured 2016 MiB (update both together)")
pack_go = (root / "appliance-cli/internal/setup/pack.go").read_text()

# (pack id, SKU file, pack.go constant, sidecar floor MiB, ClamAV floor MiB or None)
packs = [
    ("lite", "community-lite.env", "PackCommunityLite", math.ceil(SIDECAR_PEAK_MIB * 1.3), None),
    ("community", "community-standard.env", "PackCommunityStandard", math.ceil(SIDECAR_PEAK_MIB * 1.14),
     math.ceil(CLAMAV_PEAK_MIB * 1.3)),
]
for pack, env_file, const, sidecar_floor, clamav_floor in packs:
    env = sku(env_file)
    got = mib(env.get("SWG_SIDECAR_MEM_LIMIT", "0m"))
    if got < sidecar_floor:
        fail(f"{env_file} SWG_SIDECAR_MEM_LIMIT={got}m, need >= {sidecar_floor}m (measured peak {SIDECAR_PEAK_MIB} MiB)")
    if clamav_floor is not None:
        got_c = mib(env.get("SWG_CLAMAV_MEM_LIMIT", "0m"))
        if got_c < clamav_floor:
            fail(f"{env_file} SWG_CLAMAV_MEM_LIMIT={got_c}m, need >= {clamav_floor}m (measured peak {CLAMAV_PEAK_MIB} MiB)")
    m = re.search(r"\{" + const + r', "[^"]*", "[^"]*", \d+, (\d+),', pack_go)
    if not m:
        fail(f"cannot read the RAM floor of {const} in setup/pack.go")
    floor_gib = int(m.group(1))
    mem_total = int(floor_gib * 1024 * MEMTOTAL_SHARE)
    for state in ("sso_off", "sso_on"):
        gw = load_gateway_reserve_mib(pack, sso_enabled=state == "sso_on")
        seats = effective_max_sessions(configured=10, licence_cap=10, mem_total_mib=mem_total,
                                       gateway_reserve_mib=gw, appliance=True)
        spare = mem_total - gw - 1024 - 2560
        if seats < 1:
            fail(f"{pack} {state}: 0 secure-browser sessions at the {floor_gib} GiB floor (MemTotal ~{mem_total} MiB, "
                 f"reserve {gw} MiB); the website promises 1")
        print(f"{ME}: OK: {pack} {state}: {seats} session(s) at {floor_gib} GiB, reserve {gw} MiB, {spare} MiB spare")
print(f"{ME}: OK")
PY
