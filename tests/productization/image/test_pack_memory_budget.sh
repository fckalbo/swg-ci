#!/usr/bin/env bash
# Pack memory budget (proof35). Two promises, checked against the files the appliance reads:
#
# 1. The sidecar and Community's ClamAV get the memory they were measured to need. At 1536m the
#    kernel OOM-killed a sidecar gunicorn worker about every 30 s (diag24, Lite) and during a backup
#    of the box's ~1.09M list entries (Community round 2: nginx 502); unconstrained, the sidecar
#    peaked at 2016 MiB through a backup create + restore (diag25). ClamAV: clamd alone holds 1136 MiB,
#    but freshclam test-loads each update in the same container while clamd runs: 1782 MiB (daily),
#    2084 MiB (full) (diag27; at 1536m every daily update killed clamd). Floors: sidecar >= peak +14%
#    (2304m, the Community ruling; Lite takes the +30% rule, 2688m), ClamAV >= its peak +10% (2304m).
# 2. One secure-browser session where the product promises one (founder rulings 2026-12-18): Lite at
#    its 12 GiB floor in both SSO states; Community at its 16 GiB floor with SSO off, and at 18 GiB with
#    SSO on. Goblin admits sessions from MemTotal minus the committed gateway reserve
#    (load_gateway_reserve_mib; generated from the compose render with the SKU limits) minus its own
#    reserve, 2560 MiB each; MemTotal of a VM is ~97.5% of its RAM (15986 of 16384 MiB on the proof VM).
#
# The SKU file checked is the one Setup writes into the stack .env (stackenv.SKUEnvRel): for Community that
# is community.env, not community-standard.env (proof36: the box ran community.env's 1536m while the reserve
# and this test read community-standard.env's 2304m). Both files must carry the same memory limits, since
# the image build and export read community-standard.env.
set -euo pipefail
REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
python3 - "$REPO_ROOT" <<'PY'
import json, math, re, sys
from pathlib import Path

root = Path(sys.argv[1])
sys.path.insert(0, str(root / "scripts/goblin"))
from max_sessions import effective_max_sessions  # noqa: E402
from pack_memory_budget import load_gateway_reserve_mib  # noqa: E402
from compose_config_test import SETUP_SKU_FILE  # noqa: E402

ME = "test_pack_memory_budget"
MEMTOTAL_SHARE = 0.975  # measured 15986 / 16384 MiB on the proof VM
SIDECAR_PEAK_MIB = 2016  # diag25: cgroup memory.peak through a backup create + restore
CLAMAV_PEAK_MIB = 2084  # diag27: clamd + freshclam's test load of a full update (daily: 1782)
# RAM (GiB) at which each pack and SSO state must give 1 session; None = the pack's RAM floor (setup/pack.go).
PROMISE_GIB = {("lite", "sso_off"): None, ("lite", "sso_on"): None,
               ("community", "sso_off"): None, ("community", "sso_on"): 18}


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
if table["community"].get("clamav", {}).get("peak_mib") != CLAMAV_PEAK_MIB:
    fail("memory-limits.json community clamav peak is not the measured 2084 MiB (update both together)")
pack_go = (root / "appliance-cli/internal/setup/pack.go").read_text()

# The file Setup applies per pack, read from stackenv.SKUEnvRel, must be the one checked here and the one the
# reserve render reads (compose_config_test.SETUP_SKU_FILE).
sku_go = (root / "appliance-cli/internal/stackenv/sku_pack.go").read_text()
body = sku_go.split("func SKUEnvRel(", 1)[1].split("\n}\n", 1)[0]
setup_file = {}
for wizard, pack in (("community-lite", "lite"), ("community-standard", "community")):
    m = re.search(r'case [^:]*"' + wizard + r'"[^:]*:\s*return filepath\.Join\("config", "sku", "([^"]+)"\)', body)
    if not m:
        fail(f"cannot read the SKU file of {wizard} in stackenv.SKUEnvRel")
    setup_file[pack] = m.group(1)
if setup_file != SETUP_SKU_FILE:
    fail(f"stackenv.SKUEnvRel uses {setup_file}, compose_config_test.SETUP_SKU_FILE says {SETUP_SKU_FILE}")


def mem_keys(env_file: str) -> dict[str, str]:
    return {k: v for k, v in sku(env_file).items() if re.fullmatch(r"SWG_[A-Z0-9_]+_MEM_LIMIT", k)}


# The image build and export read community-standard.env: its limits must be Setup's.
if mem_keys("community-standard.env") != mem_keys(setup_file["community"]):
    a, b = mem_keys("community-standard.env"), mem_keys(setup_file["community"])
    diff = sorted(k for k in set(a) | set(b) if a.get(k) != b.get(k))
    fail(f"community-standard.env and {setup_file['community']} disagree on {diff}")

# (pack id, SKU file, pack.go constant, sidecar floor MiB, ClamAV floor MiB or None)
packs = [
    ("lite", setup_file["lite"], "PackCommunityLite", math.ceil(SIDECAR_PEAK_MIB * 1.3), None),
    ("community", setup_file["community"], "PackCommunityStandard", math.ceil(SIDECAR_PEAK_MIB * 1.14),
     math.ceil(CLAMAV_PEAK_MIB * 1.1)),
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
    for state in ("sso_off", "sso_on"):
        ram_gib = PROMISE_GIB[(pack, state)] or floor_gib
        mem_total = int(ram_gib * 1024 * MEMTOTAL_SHARE)
        gw = load_gateway_reserve_mib(pack, sso_enabled=state == "sso_on")
        seats = effective_max_sessions(configured=10, licence_cap=10, mem_total_mib=mem_total,
                                       gateway_reserve_mib=gw, appliance=True)
        spare = mem_total - gw - 1024 - 2560
        if seats < 1:
            fail(f"{pack} {state}: 0 secure-browser sessions at {ram_gib} GiB (MemTotal ~{mem_total} MiB, "
                 f"reserve {gw} MiB); the product promises 1")
        print(f"{ME}: OK: {pack} {state}: {seats} session(s) at {ram_gib} GiB (floor {floor_gib}), reserve {gw} MiB, "
              f"{spare} MiB spare")
print(f"{ME}: OK")
PY
