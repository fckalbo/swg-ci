"""W2-PF3 round 3: a CA activation leaves the box fully old or fully new, whatever stops it.

The tail of an activation (after the live CA is replaced) is: the live pair renamed into place,
the TLS bump's copy published, Envoy's CA copy synced, the "activated" state written, the staged
CA removed. A failure at any of these points (an exception, or the process killed there) must
not leave a new live CA with an old bump or Envoy copy and nothing left to confirm or abort:

- an exception: the activation is rolled back on the spot (live CA, bump copy and Envoy copy
  old again, state pending_confirm, staged CA kept) and CaActivationError is raised;
- a kill: the next action of the certificate manager (its start, or a confirm/abort/start call)
  finds the interrupted activation and rolls it back the same way.

"Fully old": live pair, bump pair and Envoy's ca.crt are the old CA, the state is pending_confirm
and the staged CA is still there. "Fully new": all three are the new CA, the state is activated.
"""

from __future__ import annotations

import os
import subprocess
import sys
import textwrap
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
RUNTIME = ROOT / "scripts" / "runtime"
sys.path.insert(0, str(RUNTIME))

import cert_rotation_lib  # noqa: E402
from certmgmt import ca_lifecycle  # noqa: E402
from certmgmt.ca_store import fingerprint_sha256, load_pem_cert  # noqa: E402
from certmgmt.crypto import generate_ca_pem, issue_leaf_pem  # noqa: E402

POINTS = ("promote", "bump_publish", "envoy_sync", "state_write")


def _fp(p: Path) -> str:
    return fingerprint_sha256(load_pem_cert(p))


class Box:
    def __init__(self, base: Path) -> None:
        self.certs = base / "certs"
        self.certs.mkdir()
        self.crt, self.key = self.certs / "ca.crt", self.certs / "ca.key"
        self.bump = self.certs / "tls-bump"
        self.envoy = self.certs / "envoy"
        pem, key = generate_ca_pem(common_name="Old CA", valid_days=30, key_size=2048)
        self.crt.write_text(pem)
        self.key.write_text(key)
        os.chmod(self.key, 0o600)
        leaf, leaf_key = issue_leaf_pem("swg.local", self.crt, self.key, validity_days=30)
        (self.certs / "server.crt").write_text(leaf)
        (self.certs / "server.key").write_text(leaf_key)
        os.chmod(self.certs / "server.key", 0o640)
        self.bump.mkdir()
        (self.bump / "ca.crt").write_text(pem)
        (self.bump / "ca.key").write_text(key)
        os.chmod(self.bump / "ca.key", 0o440)
        os.chmod(self.bump, 0o2750)
        ca_lifecycle.sync_envoy_certs_copy(certs_dir=self.certs, strict=True)
        self.old_fp, self.old_key = _fp(self.crt), self.key.read_bytes()
        ca_lifecycle.start_ca_rotation(
            ca_cert=self.crt, ca_key=self.key, body={"common_name": "New CA", "key_size": 2048}
        )
        self.new_fp = _fp(ca_lifecycle.staged_ca_path(self.crt))
        self.new_key = (self.certs / ca_lifecycle.STAGE_DIRNAME / "ca.key.new").read_bytes()

    def picture(self) -> dict:
        return {
            "live": (_fp(self.crt), self.key.read_bytes()),
            "bump": (_fp(self.bump / "ca.crt"), (self.bump / "ca.key").read_bytes()),
            "envoy": _fp(self.envoy / "ca.crt"),
            "state": ca_lifecycle.rotation_state(self.crt)["status"],
            "staged": ca_lifecycle.staged_ca_path(self.crt).is_file(),
        }

    def assert_fully_old(self, why: str) -> None:
        p = self.picture()
        want = {
            "live": (self.old_fp, self.old_key),
            "bump": (self.old_fp, self.old_key),
            "envoy": self.old_fp,
            "state": "pending_confirm",
            "staged": True,
        }
        assert p == want, f"{why}: not fully old: " + str({k: p[k] == want[k] for k in want})

    def assert_fully_new(self, why: str) -> None:
        p = self.picture()
        assert p["live"] == (self.new_fp, self.new_key), why
        assert p["bump"] == (self.new_fp, self.new_key), why
        assert p["envoy"] == self.new_fp, why
        assert p["state"] == "activated", why
        assert not [n for n in os.listdir(self.bump) if n.startswith(".")], why


def _break(monkeypatch, box: Box, point: str, action) -> None:
    """Make `action()` happen once, at POINT of the activation tail."""
    real_replace = cert_rotation_lib.atomic_replace
    real_sync = ca_lifecycle.sync_envoy_certs_copy
    real_write = ca_lifecycle._atomic_write_text
    fired = []
    once = action

    def action() -> None:  # noqa: F811 - one shot: the rollback must not hit it again
        if not fired:
            fired.append(1)
            once()

    def replace(src, dst):
        dst = Path(dst)
        if point == "promote" and dst == box.key:  # live ca.crt already replaced
            action()
        if point == "bump_publish" and dst == box.bump / "ca.crt":  # bump key already replaced
            action()
        return real_replace(src, dst)

    def sync(**kw):
        out = real_sync(**kw)
        if point == "envoy_sync":  # Envoy's copy already the new CA
            action()
        return out

    def write(path, text, **kw):
        if point == "state_write" and '"activated"' in text:
            action()
        return real_write(path, text, **kw)

    import importlib

    for name in ("cert_rotation_lib", "scripts.runtime.cert_rotation_lib"):
        try:
            mod = importlib.import_module(name)
        except ImportError:
            continue
        monkeypatch.setattr(mod, "atomic_replace", replace)
    monkeypatch.setattr(ca_lifecycle, "sync_envoy_certs_copy", sync)
    monkeypatch.setattr(ca_lifecycle, "_atomic_write_text", write)


@pytest.mark.parametrize("point", POINTS)
def test_failure_in_the_tail_rolls_back_then_a_retry_activates(tmp_path: Path, monkeypatch, point: str) -> None:
    box = Box(tmp_path)

    def boom() -> None:
        raise OSError(28, "No space left on device")

    _break(monkeypatch, box, point, boom)
    with pytest.raises(ca_lifecycle.CaActivationError) as err:
        ca_lifecycle.confirm_ca_rotation(ca_cert=box.crt, ca_key=box.key)
    assert "not activated" in str(err.value), str(err.value)
    box.assert_fully_old(f"after a failure at {point}")
    monkeypatch.undo()
    ca_lifecycle.confirm_ca_rotation(ca_cert=box.crt, ca_key=box.key)
    box.assert_fully_new(f"retry after a failure at {point}")


_KILL = """
import os, sys
from pathlib import Path
sys.path.insert(0, {runtime!r})
sys.path.insert(0, {tests!r})
import pytest
from test_certmgmt_ca_activation_tail import Box, _break
from certmgmt import ca_lifecycle
box = Box.__new__(Box)
box.certs = Path({certs!r}); box.crt = box.certs / "ca.crt"; box.key = box.certs / "ca.key"
box.bump = box.certs / "tls-bump"; box.envoy = box.certs / "envoy"
mp = pytest.MonkeyPatch()
_break(mp, box, {point!r}, lambda: os._exit(137))
ca_lifecycle.confirm_ca_rotation(ca_cert=box.crt, ca_key=box.key)
os._exit(0)
"""


def _kill_at(box: Box, point: str) -> None:
    code = _KILL.format(runtime=str(RUNTIME), tests=str(Path(__file__).parent), certs=str(box.certs), point=point)
    r = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, timeout=120)
    assert r.returncode == 137, f"the activation was not killed at {point}: rc={r.returncode} {r.stderr[-400:]}"


@pytest.mark.parametrize("point", POINTS)
def test_kill_in_the_tail_is_rolled_back_by_the_next_start(tmp_path: Path, point: str) -> None:
    box = Box(tmp_path)
    _kill_at(box, point)
    # The certificate manager's start (cert_rotation_daemon.main) runs this before serving.
    ca_lifecycle.recover_interrupted_activation(ca_cert=box.crt, ca_key=box.key)
    box.assert_fully_old(f"after a kill at {point} and the next start")
    ca_lifecycle.confirm_ca_rotation(ca_cert=box.crt, ca_key=box.key)
    box.assert_fully_new(f"confirm after a kill at {point}")


@pytest.mark.parametrize("point", POINTS)
def test_kill_in_the_tail_then_abort_is_fully_old(tmp_path: Path, point: str) -> None:
    box = Box(tmp_path)
    _kill_at(box, point)
    ca_lifecycle.abort_ca_rotation(ca_cert=box.crt)  # without a restart in between
    p = box.picture()
    assert p["live"] == (box.old_fp, box.old_key) and p["bump"] == (box.old_fp, box.old_key), p
    assert p["envoy"] == box.old_fp and p["state"] in ("idle",), p


def test_daemon_start_runs_the_recovery() -> None:
    text = (RUNTIME / "cert_rotation_daemon.py").read_text(encoding="utf-8")
    main = text[text.index("def main()") :]
    assert "recover_interrupted_activation(" in main.split("threading.Thread(", 1)[0], (
        "cert_rotation_daemon.main must recover an interrupted CA activation before it serves"
    )
