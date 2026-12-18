"""proof36 (grok fx36 P2): every stack start puts the memory limits of the SKU file Setup applies into
the stack .env (`prep_sku_mem_limits`), so a box that first got sidecar 1536m does not keep it
through updates. Only the free packs on the lite layout are touched."""

from __future__ import annotations

import os
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]

_RUN = r"""
set -euo pipefail
ROOT=$1
log() { printf 'LOG %s\n' "$*"; }
die() { printf 'DIE %s\n' "$*" >&2; exit 1; }
source "$ROOT/scripts/appliance/stack-prepare/lib-stack-prepare.sh"
prep_sku_mem_limits
"""


def _sku_limits(name: str) -> dict[str, str]:
    out = {}
    for line in (ROOT / "config/sku" / name).read_text(encoding="utf-8").splitlines():
        k, sep, v = line.strip().partition("=")
        if sep and k.startswith("SWG_") and k.endswith("_MEM_LIMIT"):
            out[k] = v
    return out


def _root(tmp_path: Path, dotenv: str, sku_dir: Path | None = None) -> Path:
    root = tmp_path / "opt-amastan"
    root.mkdir()
    (root / "scripts").symlink_to(ROOT / "scripts")
    (root / "config").mkdir()
    (root / "config/sku").symlink_to(sku_dir or (ROOT / "config/sku"))
    (root / ".env").write_text(dotenv, encoding="utf-8")
    (root / ".env").chmod(0o600)
    return root


def _run(root: Path) -> subprocess.CompletedProcess:
    env = {k: v for k, v in os.environ.items() if not k.startswith("SWG_")}
    return subprocess.run(["bash", "-c", _RUN, "bash", str(root)], cwd=root, env=env,
                          capture_output=True, text=True, timeout=60)


def _dotenv(root: Path) -> list[str]:
    return (root / ".env").read_text(encoding="utf-8").splitlines()


@pytest.mark.parametrize("pack,sku", [("lite", "community-lite.env"), ("community", "community.env")])
def test_stale_limits_are_replaced_and_missing_ones_added(pack: str, sku: str, tmp_path: Path) -> None:
    want = _sku_limits(sku)
    assert "SWG_SIDECAR_MEM_LIMIT" in want
    first, *rest = sorted(want)
    dotenv = (
        "# stack .env\nREDIS_PASSWORD=secret-value\n"
        f"SWG_PACK={pack}\nSWG_LAYOUT=lite\n"
        "SWG_SIDECAR_MEM_LIMIT=1536m\nSWG_SIDECAR_MEM_LIMIT=1g\n"  # stale, and a repeat
        "UNRELATED=keep=this\n"
    )
    root = _root(tmp_path, dotenv)
    proc = _run(root)
    assert proc.returncode == 0, proc.stderr
    lines = _dotenv(root)
    for k, v in want.items():
        assert [line for line in lines if line.startswith(k + "=")] == [f"{k}={v}"], k
    # Everything else is kept, in place.
    assert lines[:4] == ["# stack .env", "REDIS_PASSWORD=secret-value", f"SWG_PACK={pack}", "SWG_LAYOUT=lite"]
    assert "UNRELATED=keep=this" in lines
    assert (root / ".env").stat().st_mode & 0o777 == 0o600
    assert f"memory limits of pack {pack} applied" in proc.stdout
    # A second start changes nothing and says nothing.
    before = (root / ".env").read_bytes()
    again = _run(root)
    assert again.returncode == 0 and "applied" not in again.stdout
    assert (root / ".env").read_bytes() == before


@pytest.mark.parametrize("dotenv", [
    "SWG_PACK=community\nSWG_LAYOUT=ha\nSWG_SIDECAR_MEM_LIMIT=6g\n",       # the HA lab
    "SWG_PACK=business-50\nSWG_LAYOUT=lite\nSWG_SIDECAR_MEM_LIMIT=3g\n",   # another pack
    "SWG_LAYOUT=lite\nSWG_SIDECAR_MEM_LIMIT=3g\n",                         # no pack
])
def test_other_layouts_and_packs_are_left_alone(dotenv: str, tmp_path: Path) -> None:
    root = _root(tmp_path, dotenv)
    proc = _run(root)
    assert proc.returncode == 0, proc.stderr
    assert (root / ".env").read_text(encoding="utf-8") == dotenv


def test_a_malformed_sku_limit_stops_the_start(tmp_path: Path) -> None:
    sku = tmp_path / "sku"
    sku.mkdir()
    (sku / "community.env").write_text("SWG_PACK=community\nSWG_SIDECAR_MEM_LIMIT=2g;reboot\n", encoding="utf-8")
    dotenv = "SWG_PACK=community\nSWG_LAYOUT=lite\nSWG_SIDECAR_MEM_LIMIT=1536m\n"
    root = _root(tmp_path, dotenv, sku_dir=sku)
    proc = _run(root)
    assert proc.returncode != 0
    assert "not <digits>[kmg]" in proc.stderr
    assert (root / ".env").read_text(encoding="utf-8") == dotenv


def test_stack_start_runs_it_before_the_reserve_and_compose() -> None:
    text = (ROOT / "scripts/appliance/stack-prepare/lib-stack-prepare.sh").read_text(encoding="utf-8")
    body = text.split("\namastan_stack_prepare() {\n", 1)[1].split("\n}\n", 1)[0]
    steps = [line.strip() for line in body.splitlines() if line.strip().startswith("prep_")]
    assert steps.index("prep_merge_missing_secrets") < steps.index("prep_sku_mem_limits")
    assert steps.index("prep_sku_mem_limits") < steps.index("prep_goblin_gateway_reserve") < steps.index("prep_stage1")
