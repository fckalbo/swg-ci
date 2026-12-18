#!/usr/bin/env bash
# Pack memory budget (proof35): on the Community proof box the kernel killed sidecar-a gunicorn workers
# for memory (cgroup OOM, workers at 0.83-0.88 GB, sidecar at 1.34 of 1.5 GiB idle-to-busy) during a
# backup create/restore of the box's own ~1.09M-entry lists, and clamd was OOM-killed while loading
# its signature database (ClamAV "Unable to contact server"). Each worker loads its own model copy.
# Floors: the sidecar needs >= 2560m and Community's ClamAV >= 2048m; the sum of the pack's container
# limits must leave >= 4 GiB of the pack's RAM floor (setup/pack.go) for the OS and remote-browser
# sessions.
set -euo pipefail
REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
ME=test_pack_memory_budget
python3 - "$REPO_ROOT" <<'PY'
import re, sys
from pathlib import Path

root = Path(sys.argv[1])
ME = "test_pack_memory_budget"
GIB = 1024 ** 3


def to_bytes(v: str) -> int:
    m = re.fullmatch(r"(\d+)([kmg])", v.strip().lower())
    if not m:
        raise SystemExit(f"{ME}: FAIL: cannot read memory limit {v!r}")
    return int(m.group(1)) * {"k": 1024, "m": 1024 ** 2, "g": GIB}[m.group(2)]


def limits(env_file: str) -> dict[str, int]:
    out = {}
    for line in (root / "config/sku" / env_file).read_text().splitlines():
        m = re.fullmatch(r"(SWG_[A-Z_]+_MEM_LIMIT)=(\S+)", line.strip())
        if m:
            out[m.group(1)] = to_bytes(m.group(2))
    return out


# (pack file, RAM floor GiB from appliance-cli/internal/setup/pack.go, required floors)
packs = [
    ("community-lite.env", 12, {"SWG_SIDECAR_MEM_LIMIT": 2560}),
    ("community-standard.env", 16, {"SWG_SIDECAR_MEM_LIMIT": 2560, "SWG_CLAMAV_MEM_LIMIT": 2048}),
]
pack_go = (root / "appliance-cli/internal/setup/pack.go").read_text()
for env_file, floor_gib, need in packs:
    name = "PackCommunityLite" if "lite" in env_file else "PackCommunityStandard"
    m = re.search(r"\{" + name + r', "[^"]*", "[^"]*", \d+, (\d+),', pack_go)
    if not m or int(m.group(1)) != floor_gib:
        raise SystemExit(f"{ME}: FAIL: {name} RAM floor in pack.go is not {floor_gib} GiB (update this test)")
    lim = limits(env_file)
    for key, mib in need.items():
        got = lim.get(key, 0) // (1024 ** 2)
        if got < mib:
            raise SystemExit(f"{ME}: FAIL: {env_file} {key}={got}m, need >= {mib}m (proof35 OOM kills)")
    total = sum(lim.values())
    if total > (floor_gib - 4) * GIB:
        raise SystemExit(f"{ME}: FAIL: {env_file} limits sum to {total / GIB:.2f} GiB, over the "
                         f"{floor_gib} GiB floor minus 4 GiB for the OS and remote-browser sessions")
    print(f"{ME}: OK: {env_file} limits {total / GIB:.2f} GiB of a {floor_gib} GiB floor")
print(f"{ME}: OK")
PY
