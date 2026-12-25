"""W2-L: the gateway reserve has two numbers per pack, and no reader takes too little.

* `load_gateway_reserve_mib` gives the SSO-on number unless it is told the switch is off;
* every reader of `config/packs/gateway-reserve.json` goes through it (the list is pinned);
* on the appliance the reserve becomes a session limit: `render-appliance-env.sh` writes it at
  Setup and stack start refreshes it (`prep_goblin_gateway_reserve`). Both read the switch
  with the shared reader (`scripts/appliance/lib-sso-enabled.sh`): only an explicit "off" gets
  the smaller number;
* the published table (docs/packs.md) is on the SSO-on number.

No Docker here: the numbers are the committed ones (their drift from the renders is
tests/scripts/test_gateway_reserve_json.py). Everything is written under the test's own
temporary directory; the product scripts run from a temporary root that links to the
checkout's `scripts` and `config`.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import stat
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts/goblin"))

import pack_memory_budget  # noqa: E402
from max_sessions import effective_max_sessions, render_appliance_max_sessions  # noqa: E402
from pack_memory_budget import load_gateway_reserve_mib  # noqa: E402

RESERVE = json.loads((ROOT / "config/packs/gateway-reserve.json").read_text(encoding="utf-8"))
PACKS = ("lite", "community")

# .env text for the switch -> which number the appliance must use. Only an explicit value that
# is not exactly 1 is "off" (the stack does not start Keycloak for it); a switch nobody set
# gets the larger number.
SWITCH_CASES = [
    ("SWG_SSO_ENABLED=1\n", "sso_on"),
    ("SWG_SSO_ENABLED=0\n", "sso_off"),
    ("", "sso_on"),
    ("# SWG_SSO_ENABLED=0\n", "sso_on"),
    ("SWG_SSO_ENABLED=\n", "sso_off"),
    ("SWG_SSO_ENABLED=true\n", "sso_off"),
    ("SWG_SSO_ENABLED=0\nSWG_SSO_ENABLED=1\n", "sso_on"),
    ("SWG_SSO_ENABLED=1\nSWG_SSO_ENABLED=0\n", "sso_off"),
    ("SWG_SSO_ENABLED =1\n", "sso_on"),
    ('SWG_SSO_ENABLED="1"\n', "sso_on"),
]


def test_the_file_has_two_numbers_per_pack_and_sso_on_is_the_larger():
    for pack in PACKS:
        entry = RESERVE[pack]
        assert set(entry) == {"sso_off", "sso_on"}, (pack, entry)
        assert entry["sso_on"] > entry["sso_off"] > 0, (pack, entry)


@pytest.mark.parametrize("pack", PACKS)
def test_the_loader_gives_the_sso_on_number_unless_told_the_switch_is_off(pack: str):
    assert load_gateway_reserve_mib(pack) == RESERVE[pack]["sso_on"]
    assert load_gateway_reserve_mib(pack, sso_enabled=True) == RESERVE[pack]["sso_on"]
    assert load_gateway_reserve_mib(pack, sso_enabled=False) == RESERVE[pack]["sso_off"]


def test_the_loader_refuses_a_file_that_does_not_say_which_number_it_is(tmp_path, monkeypatch):
    old = tmp_path / "gateway-reserve.json"
    old.write_text(json.dumps({"lite": 6400}), encoding="utf-8")
    monkeypatch.setattr(pack_memory_budget, "GATEWAY_RESERVE_JSON", old)
    with pytest.raises(ValueError, match="two-number form"):
        load_gateway_reserve_mib("lite")
    old.write_text(json.dumps({"lite": {"sso_off": 5000}}), encoding="utf-8")
    with pytest.raises(ValueError, match="sso_on"):
        load_gateway_reserve_mib("lite", sso_enabled=False)


# --- every consumer -------------------------------------------------------------------

_SCAN_DIRS = ("scripts", "packaging", "appliance-cli", "sidecar/app", "third_party/goblin", "compose", "tests/productization")
_SCAN_SUFFIXES = {".py", ".sh", ".go", ".yml", ".yaml", ".json", ""}
_SKIP_PARTS = {"node_modules", "target", ".git", "__pycache__", "testdata"}


def _product_files():
    for top in _SCAN_DIRS:
        for path in sorted((ROOT / top).rglob("*")):
            if not path.is_file() or path.is_symlink() or path.suffix not in _SCAN_SUFFIXES:
                continue
            if _SKIP_PARTS & set(path.relative_to(ROOT).parts):
                continue
            if path.stat().st_size > 2_000_000:
                continue
            yield path


def _mentioning(needle: str) -> set[str]:
    out = set()
    for path in _product_files():
        try:
            text = path.read_text(encoding="utf-8")
        except UnicodeDecodeError:
            continue
        if needle in text:
            out.add(path.relative_to(ROOT).as_posix())
    return out



def _the_update_bundle_only_names_the_reserve_file() -> None:
    """RULING (CTO) W9 ITEM 7 ROUND 1 Q-RESERVE: the update builder names the file only as one
    line of its update list (UPDATE_CONFIG_PATHS), which it copies byte for byte into the bundle;
    it never opens, parses or edits it (no jq, python, sed or grep on it)."""
    text = (ROOT / "scripts/release/build-update-bundle.sh").read_text(encoding="utf-8")
    lines = [ln for ln in text.splitlines() if "gateway-reserve" in ln]
    assert lines == ["  config/packs/gateway-reserve.json"], lines
    m = re.search(r"(?ms)^UPDATE_CONFIG_PATHS=\(\n(.*?)^\)", text)
    assert m and "  config/packs/gateway-reserve.json" in m.group(1).splitlines(), "named outside the update list"
    copy = re.search(r'(?m)^\s*cp -p "\$REPO_ROOT/\$rel" "\$BUNDLE/config/\$rel"', text)
    assert copy, "the list entries are copied as they are (cp -p), not read"
    rest = re.sub(r"(?ms)^UPDATE_CONFIG_PATHS(?:_LITE)?=\(\n.*?^\)", "", text)  # the lists: paths only
    assert not re.search(r"(?i)gateway.?reserve|load_gateway_reserve|import pack_memory_budget|pack_memory_budget\.", rest), (
        "build-update-bundle.sh reads the reserve some other way"
    )


def test_every_reader_of_the_reserve_file_goes_through_the_loader():
    """Pinned: the only code that opens gateway-reserve.json is the loader and the generator,
    and the only callers of the loader are the Setup render, the stack-start refresh and the
    image check. A new reader has to be added here, with its answer to "which number"."""
    assert _mentioning("gateway-reserve.json") - {"packaging/image/amastan-source-paths.txt"} == {
        "scripts/goblin/pack_memory_budget.py",
        "scripts/goblin/gateway_reserve_gen.py",
        "scripts/goblin/compose_config_test.py",  # a comment
        "scripts/ci/test-packs.sh",  # the label of the --check step
        "scripts/appliance/lib-sso-enabled.sh",  # a comment
        "scripts/appliance/stack-prepare/lib-stack-prepare.sh",  # a comment and an error text
        "scripts/release/build-update-bundle.sh",  # copies it into the update bundle
    }
    _the_update_bundle_only_names_the_reserve_file()
    assert _mentioning("load_gateway_reserve_mib") == {
        "scripts/goblin/pack_memory_budget.py",
        "scripts/goblin/gateway_reserve_gen.py",  # its docstring points to the loader; it does not call it
        "scripts/goblin/render-appliance-env.sh",
        "scripts/appliance/stack-prepare/lib-stack-prepare.sh",
        "tests/productization/test_image_source_allowlist.sh",
        "tests/productization/image/test_pack_memory_budget.sh",  # both numbers: 1 session at each pack's floor
    }
    # The two appliance callers pass the switch; the image check takes the default (SSO-on).
    for rel in ("scripts/goblin/render-appliance-env.sh", "scripts/appliance/stack-prepare/lib-stack-prepare.sh"):
        text = (ROOT / rel).read_text(encoding="utf-8")
        assert 'load_gateway_reserve_mib(sys.argv[1], sso_enabled=sys.argv[2] != "off")' in text, rel
        assert "amastan_sso_enabled_resolve" in text and "amastan_sso_enabled_reserve_state" in text, rel
        assert not re.search(r"sed[^\n]*SWG_SSO_ENABLED", text), (rel, "reads the switch without the shared reader")


# --- the appliance: Setup render and stack start ---------------------------------------


def _temp_root(tmp_path: Path, dotenv: str) -> Path:
    """A stack root whose `scripts` and `config` are the checkout's and whose .env is ours."""
    root = tmp_path / "opt-amastan"
    root.mkdir()
    (root / "scripts").symlink_to(ROOT / "scripts")
    (root / "config").symlink_to(ROOT / "config")
    (root / ".env").write_text(dotenv, encoding="utf-8")
    return root


def _clean_env(**extra: str) -> dict[str, str]:
    env = {k: v for k, v in os.environ.items() if k not in ("SWG_SSO_ENABLED", "SWG_PACK", "AMASTAN_RENDER_DEPTH")}
    env.pop("GOBLIN_FIXTURE_GATEWAY_RESERVE_MIB", None)
    env.update(extra)
    return env


def _value(path: Path, key: str) -> str:
    found = [line.split("=", 1)[1] for line in path.read_text(encoding="utf-8").splitlines() if line.startswith(key + "=")]
    assert len(found) == 1, (key, found)
    return found[0]


@pytest.mark.skipif(not shutil.which("openssl"), reason="render-appliance-env.sh needs openssl")
@pytest.mark.parametrize("pack", PACKS)
@pytest.mark.parametrize("switch,state", SWITCH_CASES)
def test_setup_render_writes_the_number_of_the_switch(switch: str, state: str, pack: str, tmp_path):
    """render-appliance-env.sh as Setup runs it (not --fixture), on a .env with this switch.
    The script also sources the .env as shell after it has read the switch; a line like
    `SWG_SSO_ENABLED =1` is not shell, and the number must still be the shared reader's."""
    root = _temp_root(tmp_path, f"SWG_DATA_IP=192.0.2.10\nSWG_MGMT_IP=192.0.2.11\nSWG_PACK={pack}\n{switch}")
    out = tmp_path / "goblin"
    proc = subprocess.run(
        ["bash", str(root / "scripts/goblin/render-appliance-env.sh"), "--out", str(out)],
        cwd=root, env=_clean_env(), capture_output=True, text=True, timeout=120,
    )  # fmt: skip
    assert proc.returncode == 0, proc.stderr[-2000:]
    assert int(_value(out / "appliance.env", "GOBLIN_GATEWAY_RESERVE_MIB")) == RESERVE[pack][state], (switch, pack)


@pytest.mark.skipif(not shutil.which("openssl"), reason="render-appliance-env.sh needs openssl")
def test_setup_render_takes_the_callers_switch_before_the_dotenv_one(tmp_path):
    """The shared reader's order: the caller's environment, else the .env (as stack start)."""
    root = _temp_root(tmp_path, "SWG_DATA_IP=192.0.2.10\nSWG_MGMT_IP=192.0.2.11\nSWG_PACK=lite\nSWG_SSO_ENABLED=0\n")
    out = tmp_path / "goblin"
    proc = subprocess.run(
        ["bash", str(root / "scripts/goblin/render-appliance-env.sh"), "--out", str(out)],
        cwd=root, env=_clean_env(SWG_SSO_ENABLED="1"), capture_output=True, text=True, timeout=120,
    )  # fmt: skip
    assert proc.returncode == 0, proc.stderr[-2000:]
    assert int(_value(out / "appliance.env", "GOBLIN_GATEWAY_RESERVE_MIB")) == RESERVE["lite"]["sso_on"]


_REFRESH = r"""
set -euo pipefail
ROOT=$1
export GOBLIN_PROD_DIR=$2
log() { printf 'LOG %s\n' "$*"; }
die() { printf 'DIE %s\n' "$*" >&2; exit 1; }
source "$ROOT/scripts/appliance/stack-prepare/lib-stack-prepare.sh"
prep_goblin_gateway_reserve
"""


def _refresh(root: Path, goblin: Path, **extra: str) -> subprocess.CompletedProcess:
    return subprocess.run(
        ["bash", "-c", _REFRESH, "bash", str(root), str(goblin)],
        cwd=root, env=_clean_env(**extra), capture_output=True, text=True, timeout=120,
    )  # fmt: skip


def _appliance_env(goblin: Path, reserve: int | None) -> Path:
    goblin.mkdir(exist_ok=True)
    path = goblin / "appliance.env"
    lines = ["GOBLIN_BIND_IP=192.0.2.10", "GOBLIN_MAX_SESSIONS=2"]
    if reserve is not None:
        lines.append(f"GOBLIN_GATEWAY_RESERVE_MIB={reserve}")
    lines.append("GOBLIN_RAM_RESERVE_MIB=1024")
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    path.chmod(0o640)
    return path


def _host_mem_mib() -> int | None:
    path = Path("/proc/meminfo")
    if not path.is_file():
        return None
    for line in path.read_text(encoding="utf-8").splitlines():
        if line.startswith("MemTotal:"):
            return int(line.split()[1]) // 1024
    return None


@pytest.mark.parametrize("pack", PACKS)
@pytest.mark.parametrize("switch,state", SWITCH_CASES)
def test_stack_start_puts_the_number_of_the_current_switch_in_goblins_env(switch: str, state: str, pack: str, tmp_path):
    """The Setup reserve, whichever it was, is replaced by the number of the switch as it
    is at this start. W3-P F-162: GOBLIN_MAX_SESSIONS is recomputed from host RAM + that
    reserve (never above the licence). Mode kept; a second run changes nothing."""
    root = _temp_root(tmp_path, f"SWG_PACK={pack}\nSWG_MAX_USERS=25\n{switch}")
    other = "sso_off" if state == "sso_on" else "sso_on"
    mem = _host_mem_mib()
    for before in (RESERVE[pack][other], 5824):
        path = _appliance_env(tmp_path / "goblin", before)
        proc = _refresh(root, tmp_path / "goblin")
        assert proc.returncode == 0, proc.stderr
        want = RESERVE[pack][state]
        want_sess = render_appliance_max_sessions(
            licence_cap=25, mem_total_mib=mem, gateway_reserve_mib=want
        )
        assert path.read_text(encoding="utf-8") == (
            f"GOBLIN_BIND_IP=192.0.2.10\nGOBLIN_MAX_SESSIONS={want_sess}\n"
            f"GOBLIN_GATEWAY_RESERVE_MIB={want}\nGOBLIN_RAM_RESERVE_MIB=1024\n"
        ), (switch, pack, before, proc.stdout)
        assert stat.S_IMODE(path.stat().st_mode) == 0o640
        assert f"{before} -> {want}" in proc.stdout
        again = _refresh(root, tmp_path / "goblin")
        assert again.returncode == 0 and "->" not in again.stdout, again.stdout
        assert sorted(p.name for p in (tmp_path / "goblin").iterdir()) == ["appliance.env"], "a temporary file was left"

def test_turning_sso_on_after_setup_raises_the_reserve_at_the_next_start(tmp_path):
    """The case the refresh is for: Setup with SSO off, then runtime-set SWG_SSO_ENABLED=1."""
    root = _temp_root(tmp_path, "SWG_PACK=lite\nSWG_SSO_ENABLED=0\n")
    path = _appliance_env(tmp_path / "goblin", RESERVE["lite"]["sso_off"])
    assert _refresh(root, tmp_path / "goblin").returncode == 0
    assert int(_value(path, "GOBLIN_GATEWAY_RESERVE_MIB")) == RESERVE["lite"]["sso_off"]
    (root / ".env").write_text("SWG_PACK=lite\nSWG_SSO_ENABLED=1\n", encoding="utf-8")
    assert _refresh(root, tmp_path / "goblin").returncode == 0
    assert int(_value(path, "GOBLIN_GATEWAY_RESERVE_MIB")) == RESERVE["lite"]["sso_on"]
    # What stack start exported wins over the file, as for the compose profile.
    assert _refresh(root, tmp_path / "goblin", SWG_SSO_ENABLED="0").returncode == 0
    assert int(_value(path, "GOBLIN_GATEWAY_RESERVE_MIB")) == RESERVE["lite"]["sso_off"]


def test_stack_start_leaves_an_appliance_without_goblin_alone(tmp_path):
    root = _temp_root(tmp_path, "SWG_SSO_ENABLED=1\n")
    goblin = tmp_path / "goblin"
    proc = _refresh(root, goblin)  # no directory at all
    assert proc.returncode == 0 and not goblin.exists(), proc.stderr
    path = _appliance_env(goblin, None)  # a file that never had the line: nothing is invented
    before = path.read_text(encoding="utf-8")
    assert _refresh(root, goblin).returncode == 0
    assert path.read_text(encoding="utf-8") == before


def test_stack_start_refreshes_the_reserve_after_the_upgrade_default_and_before_compose():
    """In amastan_stack_prepare: after prep_merge_missing_secrets (which adds SWG_SSO_ENABLED=1
    to a .env from before the switch), before the first step that starts a container."""
    text = (ROOT / "scripts/appliance/stack-prepare/lib-stack-prepare.sh").read_text(encoding="utf-8")
    body = text.split("\namastan_stack_prepare() {\n", 1)[1].split("\n}\n", 1)[0]
    steps = [line.strip() for line in body.splitlines() if line.strip().startswith("prep_")]
    assert steps.index("prep_merge_missing_secrets") < steps.index("prep_goblin_gateway_reserve") < steps.index("prep_mongo_rs")
    assert steps.index("prep_goblin_gateway_reserve") < steps.index("prep_stage1")


# --- the published table ---------------------------------------------------------------


# Goblin admits sessions from MemTotal, about 97.5% of the installed RAM (15,986 of 16,384 MiB on the proof VM);
# the table is on that, not on the nominal size (proof36: nominal 16 GiB showed 1 Community SSO-on session, a box 0).
MEMTOTAL_SHARE = 0.975


def _sessions(pack: str, state: str, ram_gib: int) -> int:
    return effective_max_sessions(
        configured=10,
        licence_cap=25,
        mem_total_mib=int(ram_gib * 1024 * MEMTOTAL_SHARE),
        gateway_reserve_mib=RESERVE[pack][state],
        appliance=True,
    )


def test_docs_packs_table_is_on_the_sso_on_number():
    doc = (ROOT / "docs/packs.md").read_text(encoding="utf-8")
    m = re.search(r"<!-- sessions-table:sso_on -->\n(.*?)<!-- /sessions-table -->", doc, re.S)
    assert m, "docs/packs.md: sessions table markers not found"
    rows = [[c.strip() for c in line.strip("|").split("|")] for line in m.group(1).splitlines()[2:] if line.startswith("|")]
    assert len(rows) >= 5
    for ram, lite, community in rows:
        gib = int(ram.split()[0])
        for pack, cell in (("lite", lite), ("community", community)):
            if cell == "—":
                continue
            assert int(cell.split()[0]) == _sessions(pack, "sso_on", gib), (ram, pack, cell)
    for pack in PACKS:
        for state in ("sso_on", "sso_off"):
            assert f"{RESERVE[pack][state]:,} MiB" in doc, (pack, state, "the number in docs/packs.md is not the committed one")
    # The one sentence on what an SSO-off appliance gains, checked against the numbers.
    gain = RESERVE["lite"]["sso_on"] - RESERVE["lite"]["sso_off"]
    assert RESERVE["community"]["sso_on"] - RESERVE["community"]["sso_off"] == gain
    assert f"{gain:,} MiB smaller" in doc
    # Founder 2026-12-10: accept Community 16 GiB SSO-off = 1 session after F-079 reserve raise ("Yes, accept 1").
    # Founder 2026-12-18 (proof35, sidecar measured at a 2,016 MiB peak): Lite keeps 1 session at 12 GiB in both
    # SSO states. Founder 2026-12-18 (proof36, ClamAV 2,304 MiB): Community 16 GiB = 1 session with SSO off; with
    # SSO on, 1 session needs 18 GiB.
    assert "one more session at 16 and 24 GiB on Lite (3, 6), and at 16, 24 and 32 GiB on Community (1, 4, 7)" in doc
    assert _sessions("lite", "sso_off", 16) == 3 == _sessions("lite", "sso_on", 16) + 1
    assert _sessions("lite", "sso_off", 24) == 6 == _sessions("lite", "sso_on", 24) + 1
    assert _sessions("lite", "sso_off", 12) == 1 == _sessions("lite", "sso_on", 12)
    assert [_sessions("community", "sso_off", g) for g in (16, 18, 24, 32)] == [1, 1, 4, 7]  # AI-LITE-MEM-LIMIT: 18 GiB 2 -> 1
    assert [_sessions("community", "sso_on", g) for g in (16, 18, 24)] == [0, 1, 3]
    # The sentence names every table size where SSO off gains a session; the others gain none.
    assert _sessions("lite", "sso_off", 12) == _sessions("lite", "sso_on", 12), "the sentence would be incomplete"
    assert _sessions("community", "sso_off", 18) == _sessions("community", "sso_on", 18), "the sentence would be incomplete"
    # The minimum-RAM table quotes the same sessions.
    assert f"| Lite | 12 GiB ({_sessions('lite', 'sso_on', 12)} session) | 16 GiB ({_sessions('lite', 'sso_on', 16)} sessions) |" in doc
    assert _sessions("community", "sso_off", 16) == 1 == _sessions("community", "sso_on", 18)
    assert (
        f"| Community | 16 GiB (1 session with SSO off; 18 GiB with SSO on) | 24 GiB ({_sessions('community', 'sso_on', 24)} sessions) |"
        in doc
    )
