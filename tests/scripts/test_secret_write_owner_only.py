"""Pomerium runtime config and client secrets are owner-only (0600) from their first byte.

grok final review of 3895b253 (W5-ACCESS): two hot scripts still wrote the runtime config with a bare
write_text (no 0600), the others wrote then chmod'ed (a window), the probe kept a config backup in
/tmp under the default umask, and the old grep test only caught `chmod 644`. Every writer now goes
through one idiom: mkstemp (0600, O_EXCL) in the target dir, write, fsync, os.replace.
"""

from __future__ import annotations

import importlib.util
import os
import re
import stat
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts/appliance/lib"))
import secret_write  # noqa: E402

SECRET = "fixture-secret-owner-only-0123456789"


def _load(rel: str, name: str):
    spec = importlib.util.spec_from_file_location(name, ROOT / rel)
    mod = importlib.util.module_from_spec(spec)
    assert spec.loader
    spec.loader.exec_module(mod)
    return mod


def _mode_at_rename(monkeypatch: pytest.MonkeyPatch) -> list[tuple[int, str]]:
    """Record the temp file's mode and content at the moment it is renamed over the target."""
    seen: list[tuple[int, str]] = []
    real_replace = os.replace

    def spy(src, dst, *a, **kw):
        seen.append((stat.S_IMODE(os.stat(src).st_mode), Path(src).read_text(encoding="utf-8")))
        return real_replace(src, dst, *a, **kw)

    monkeypatch.setattr(os, "replace", spy)
    return seen


@pytest.fixture
def wide_umask():
    old = os.umask(0)  # the worst case: without care a new file would be 0666
    yield
    os.umask(old)


WRITERS = [
    ("helper", lambda p, t: secret_write.write_secret_file(p, t)),
    (
        "keycloak_configure_pomerium",
        lambda p, t: _load("scripts/identity/keycloak_configure_pomerium.py", "kcp")._write_owner_only(p, t),
    ),
]


@pytest.mark.parametrize("name,write", WRITERS, ids=[w[0] for w in WRITERS])
def test_owner_only_from_first_byte(tmp_path, monkeypatch, wide_umask, name, write):
    target = tmp_path / "data" / "pomerium" / "config.yaml"
    target.parent.mkdir(parents=True)
    target.write_text("old: 1\n", encoding="utf-8")
    os.chmod(target, 0o644)  # an existing world-readable file must not keep its bits
    seen = _mode_at_rename(monkeypatch)
    write(target, f"secret: {SECRET}\n")
    assert seen == [(0o600, f"secret: {SECRET}\n")], seen  # 0600 and complete before it became the target
    assert stat.S_IMODE(target.stat().st_mode) == 0o600
    assert target.read_text(encoding="utf-8") == f"secret: {SECRET}\n"
    assert [p.name for p in target.parent.iterdir()] == ["config.yaml"]  # no temp left behind


# sidecar/app/ztna/config_render.py: sidecar/tests/test_ztna_config_render_owner_only.py (needs the sidecar deps).


def test_helper_failure_leaves_no_temp(tmp_path, monkeypatch):
    target = tmp_path / "config.yaml"

    def boom(*_a, **_kw):
        raise OSError("disk full")

    monkeypatch.setattr(os, "replace", boom)
    with pytest.raises(OSError):
        secret_write.write_secret_file(target, SECRET)
    assert list(tmp_path.iterdir()) == []


def test_root_container_fallback_is_umask_077_and_atomic(tmp_path, monkeypatch):
    """Root-owned runtime dir: the container copies under umask 077 to a temp name and renames over."""
    calls: list[list[str]] = []
    sources: list[str] = []

    def no_write(*_a, **_kw):
        raise PermissionError("root-owned dir")

    real_mkstemp = secret_write.tempfile.mkstemp

    def mkstemp(*a, dir=None, **kw):  # noqa: A002 - mirror tempfile's signature
        if dir is not None:
            raise PermissionError("root-owned dir")
        fd, path = real_mkstemp(*a, dir=str(tmp_path), **kw)
        sources.append(path)
        return fd, path

    def check_call(cmd):
        calls.append(cmd)
        src = cmd[cmd.index("-v", 5) + 1].split(":")[0]
        assert stat.S_IMODE(os.stat(src).st_mode) == 0o600
        assert Path(src).read_text(encoding="utf-8") == SECRET

    monkeypatch.setattr(secret_write.tempfile, "mkstemp", mkstemp)
    monkeypatch.setattr(secret_write.subprocess, "check_call", check_call)
    target = tmp_path / "rootowned" / "config.yaml"
    target.parent.mkdir()
    assert secret_write.write_secret_file(target, SECRET) == "docker"
    assert len(calls) == 1
    script = calls[0][-1]
    assert script.startswith("umask 077 && cp /in/config.yaml /out/.config.yaml.tmp")
    assert script.endswith("mv -f /out/.config.yaml.tmp /out/config.yaml")
    assert "chmod" not in script
    assert sources and not any(Path(s).exists() for s in sources), "local copy of the secret left behind"
    _ = no_write


# Every script that writes Pomerium runtime config goes through the owner-only writer.
POMERIUM_WRITERS = sorted(
    p for p in (ROOT / "scripts").rglob("*")
    if p.is_file() and p.suffix in {".sh", ".py"} and "pomerium" in p.read_text(encoding="utf-8", errors="ignore")
)
UNSAFE = [
    (re.compile(r"\.write_text\("), "write_text (no 0600 from the first byte)"),
    (re.compile(r"NamedTemporaryFile\("), "NamedTemporaryFile(delete=False) leaves a secret copy behind"),
    (re.compile(r"cp /in/config\.yaml /out/config\.yaml"), "container cp without umask 077 + rename"),
    (re.compile(r"chmod\s+0?644"), "world-readable"),
    (re.compile(r"/tmp/pomerium[^\"']*\.ya?ml"), "secret copy in shared /tmp"),
    (re.compile(r">\s*\"?\$?\{?[A-Za-z_]*\}?/?data/pomerium/"), "shell redirect into data/pomerium (umask bits)"),
]


def test_no_pomerium_writer_bypasses_the_owner_only_helper():
    bad = []
    for path in POMERIUM_WRITERS:
        text = path.read_text(encoding="utf-8", errors="ignore")
        writes_runtime = "data/pomerium" in text or "config/pomerium/secrets" in text or "secret_file" in text
        if not writes_runtime:
            continue
        for n, line in enumerate(text.splitlines(), 1):
            if path.name in {"secret_write.py"}:
                continue
            for rx, why in UNSAFE:
                if rx.search(line) and "read_text" not in line:
                    bad.append(f"{path.relative_to(ROOT)}:{n}: {why}: {line.strip()[:90]}")
    assert bad == [], "\n".join(bad)


def test_probe_backup_is_private_and_removed_after_restore():
    text = (ROOT / "scripts/appliance/probe-ztna-allow-any-auth.sh").read_text(encoding="utf-8")
    assert 'POMERIUM_BACKUP_DIR="$(mktemp -d)"' in text  # 0700 dir
    assert "/tmp/pomerium-config.backup.yaml" not in text
    restore = text.index('print("restored backup")')
    assert text.index('rm -rf "$POMERIUM_BACKUP_DIR"') > restore
