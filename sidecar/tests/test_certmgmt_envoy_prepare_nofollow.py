"""W2-PF3 round 3: the Envoy folder step runs as root at stack start, while the certificate
manager (uid 10004) can write certs/. It must never read, write or change through a link.

- a source in certs/ that is a link (server.key -> a host file) is refused, the host file is not
  copied into certs/envoy;
- what it writes is written through the file it created (never reopened by name), so a name
  swapped for a link between its write and its mode change cannot redirect the mode change.
"""

from __future__ import annotations

import os
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts" / "runtime"))

from certmgmt import crypto  # noqa: E402
from certmgmt import envoy_public  # noqa: E402
from certmgmt.envoy_public import EnvoyDirectoryError, prepare_envoy_directory  # noqa: E402


def _seed(tmp: Path) -> None:
    ca_pem, ca_key = crypto.generate_ca_pem(valid_days=90)
    (tmp / "ca.crt").write_text(ca_pem)
    (tmp / "ca.key").write_text(ca_key)
    chain, skey = crypto.issue_leaf_pem("swg.local", tmp / "ca.crt", tmp / "ca.key", validity_days=30)
    (tmp / "server.crt").write_text(chain)
    (tmp / "server.key").write_text(skey)
    os.chmod(tmp / "server.key", 0o640)


@pytest.mark.parametrize("name", ["server.key", "server.crt", "ca.crt"])
def test_source_link_is_refused_and_not_copied(tmp_path: Path, name: str) -> None:
    certs = tmp_path / "certs"
    certs.mkdir()
    _seed(certs)
    host = tmp_path / "host-secret"
    host.write_text("-----BEGIN PRIVATE KEY-----\nhost only\n")
    os.chmod(host, 0o600)
    (certs / name).unlink()
    os.symlink(host, certs / name)
    with pytest.raises((EnvoyDirectoryError, OSError)) as err:
        prepare_envoy_directory(certs)
    assert name in str(err.value), str(err.value)
    copied = certs / "envoy" / name
    assert not copied.exists() or "host only" not in copied.read_text(errors="replace")
    assert oct(host.stat().st_mode & 0o777) == "0o600" and host.read_text().endswith("host only\n")


def test_mode_is_set_on_the_written_file_not_by_name(tmp_path: Path, monkeypatch) -> None:
    certs = tmp_path / "certs"
    certs.mkdir()
    _seed(certs)
    host = tmp_path / "host-file"
    host.write_text("host")
    os.chmod(host, 0o600)
    real_chmod = os.chmod

    def chmod(path, mode, *a, **kw):
        # A writer that swaps the name for a link at this moment would redirect a chmod by name.
        if isinstance(path, (str, os.PathLike)) and "envoy" in str(path) and not kw.get("dir_fd"):
            raise AssertionError(f"chmod by name inside certs/envoy: {path}")
        return real_chmod(path, mode, *a, **kw)

    monkeypatch.setattr(envoy_public.os, "chmod", chmod)
    prepare_envoy_directory(certs)
    assert {p.name for p in (certs / "envoy").iterdir()} == {"ca.crt", "server.crt", "server.key"}
    assert (certs / "envoy" / "server.key").stat().st_mode & 0o777 == 0o640
    assert host.stat().st_mode & 0o777 == 0o600
