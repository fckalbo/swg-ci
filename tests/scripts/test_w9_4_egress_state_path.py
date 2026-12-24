"""Ruling W9-4 Q1 (CTO): "egress not ready" really shows when the host firewall says closed.

Before the fix both host agents read ``/run/amastan/mgmt-egress.json``. The host firewall writes
``/run/amastan/egress/mgmt-egress.json`` (W9-1e), so the agents always answered "unknown" and the
Directory row fell back to the firewall sentence.

End to end without a host change: the real ``amastan-host-firewall.sh render-egress-state`` (what
``refresh`` writes) for a closed management plane, with W9-1's fake ``ip`` and ``docker`` and its
test-gated paths under the disposable-VM marker; its output is put at the writer's path under a
test root; the Python host agent's own default path, under the same root, must read it as not ready
with the plain reason.
"""

from __future__ import annotations

import importlib.util
import json
import os
import re
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
FW = ROOT / "packaging/host/firewall/amastan-host-firewall.sh"
WITH_MARKER = ROOT / "tests/productization/with_disposable_marker.sh"
W9_1E = ROOT / "tests/scripts/test_w9_1e_export_egress_layouts.py"
BROKER_OPS = ROOT / "host-agent/swg_host_agent/broker_ops.py"


def _load(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _written_path() -> str:
    m = re.search(r"^EGRESS_STATE_FILE=\$\(fw_test_gated_path AMASTAN_MGMT_EGRESS_STATE (\S+)\)$",
                  FW.read_text(encoding="utf-8"), re.M)
    assert m, "amastan-host-firewall.sh no longer names its egress state file: update this test"
    return m.group(1)


def _closed_state_from_the_host_firewall(tmp_path: Path) -> str:
    """render-egress-state with no management plane and Setup not done: management_plane_closed."""
    w9 = _load("w9_1e_fakes", W9_1E)  # W9-1's fake ip and docker (module constants only)
    work = tmp_path / "fw"
    (work / "bin").mkdir(parents=True)
    for name, body in (("ip", w9.FAKE_IP), ("docker", w9.FAKE_DOCKER)):
        (work / "bin" / name).write_text(body, encoding="utf-8")
        (work / "bin" / name).chmod(0o755)
    (work / "ipmap").write_text("", encoding="utf-8")
    runtime = work / "runtime.env"
    runtime.write_text("ADMIN_UI_SCHEME='https'\nSWG_LICENSE_KEY_FILE='/etc/amastan/swg-license.key'\n", encoding="utf-8")
    env = {
        "PATH": f"{work / 'bin'}:{os.environ.get('PATH', '/usr/bin:/bin')}",
        "HOME": os.environ.get("HOME", str(tmp_path)),
        "TMPDIR": os.environ.get("TMPDIR", str(tmp_path)),
        "FAKE_IP_MAP": str(work / "ipmap"),
        "AMASTAN_RUNTIME_ENV": str(runtime),
        "AMASTAN_SETUP_DONE": str(work / "setup.done"),  # absent: Setup not done
        "AMASTAN_HOST_FIREWALL_STATE_DIR": str(work / "state"),
        "AMASTAN_MGMT_EGRESS_STATE": str(work / "prior.json"),  # no prior; never the host's file
        "AMASTAN_LAB_MARKER": str(work / "no-lab-marker"),
    }
    r = subprocess.run([str(WITH_MARKER), "bash", str(FW), "render-egress-state"], env=env,
                       capture_output=True, text=True, timeout=60)
    assert r.returncode == 0, r.stderr[-1500:]
    doc = json.loads(r.stdout)
    assert doc.get("state") == "not_ready" and doc.get("reason") == "management_plane_closed", doc
    return r.stdout


def test_a_closed_host_firewall_state_reads_not_ready_at_the_agents_default_path(tmp_path: Path) -> None:
    root = tmp_path / "root"
    written = root / _written_path().lstrip("/")
    written.parent.mkdir(parents=True)
    written.write_text(_closed_state_from_the_host_firewall(tmp_path), encoding="utf-8")

    saved = os.environ.pop("AMASTAN_MGMT_EGRESS_STATE", None)
    try:
        ops = _load("w9_4_broker_ops_under_test", BROKER_OPS)  # its default, not an override
    finally:
        if saved is not None:
            os.environ["AMASTAN_MGMT_EGRESS_STATE"] = saved
    read_at = root / str(ops.MGMT_EGRESS_STATE).lstrip("/")
    out = ops.read_mgmt_egress_state(read_at)
    assert out == {"ready": False, "state": "not_ready", "reason": "the management network is closed"}, (
        f"host agent default {ops.MGMT_EGRESS_STATE} vs written {_written_path()}: {out}"
    )
