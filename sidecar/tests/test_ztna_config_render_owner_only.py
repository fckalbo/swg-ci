"""The rendered Pomerium config embeds secrets: owner-only (0600) from its first byte (W5-ACCESS, grok
final review of 3895b253: the renderer wrote the temp file under the umask, then chmod'ed it)."""

from __future__ import annotations

import os
import stat
from pathlib import Path

import pytest

from sidecar.app.ztna import config_render

SECRET = "fixture-shared-secret-render-0123456789"


@pytest.fixture
def wide_umask():
    old = os.umask(0)
    yield
    os.umask(old)


def test_render_write_is_owner_only_before_it_becomes_the_target(tmp_path, monkeypatch, wide_umask):
    seen: list[tuple[int, str]] = []
    real_replace = os.replace

    def spy(src, dst, *a, **kw):
        seen.append((stat.S_IMODE(os.stat(src).st_mode), Path(src).read_text(encoding="utf-8")))
        return real_replace(src, dst, *a, **kw)

    monkeypatch.setattr(os, "replace", spy)
    target = tmp_path / "pomerium" / "config.yaml"
    target.parent.mkdir(parents=True)
    target.write_text("old\n", encoding="utf-8")
    os.chmod(target, 0o644)
    config_render._write_owner_only(target, f"shared_secret: {SECRET}\n")
    assert seen == [(0o600, f"shared_secret: {SECRET}\n")]
    assert stat.S_IMODE(target.stat().st_mode) == 0o600
    assert [p.name for p in target.parent.iterdir()] == ["config.yaml"]


def test_render_uses_the_owner_only_writer():
    src = Path(config_render.__file__).read_text(encoding="utf-8")
    assert "_write_owner_only(path, text)" in src
    assert "tmp.write_text(" not in src and "os.chmod(path" not in src
