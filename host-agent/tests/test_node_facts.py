"""W4-OBS D05/C03: host node facts — docker failure must not fake images n of m."""

from __future__ import annotations

import json
import subprocess
from pathlib import Path

import pytest

from swg_host_agent import node_facts


def test_docker_oserror_images_fact_is_not_known(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """P1: OSError from docker → whole images fact not_known (never '0 of m')."""
    manifest = tmp_path / "preloaded-images-manifest.json"
    manifest.write_text(
        json.dumps({"images": [{"image": "amastan/envoy:test"}, {"image": "amastan/sidecar:test"}]}),
        encoding="utf-8",
    )

    def boom(*_a, **_k):
        raise OSError("docker binary missing")

    monkeypatch.setattr(node_facts.subprocess, "run", boom)
    out = node_facts.read_images_loaded(manifest_path=manifest)
    assert out["state"] == "not_known"
    assert out["images_loaded"] is None
    assert out["images_total"] is None


def test_docker_timeout_images_fact_is_not_known(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """P1: TimeoutExpired from docker → whole images fact not_known."""
    manifest = tmp_path / "preloaded-images-manifest.json"
    manifest.write_text(
        json.dumps({"images": [{"image": "amastan/envoy:test"}]}),
        encoding="utf-8",
    )

    def boom(*_a, **_k):
        raise subprocess.TimeoutExpired(cmd=["docker"], timeout=5)

    monkeypatch.setattr(node_facts.subprocess, "run", boom)
    out = node_facts.read_images_loaded(manifest_path=manifest)
    assert out["state"] == "not_known"
    assert out["images_loaded"] is None


def test_docker_nonzero_daemon_error_images_fact_is_not_known(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """P1: non-zero docker rc (daemon down) → not_known, not '0 of m'."""
    manifest = tmp_path / "preloaded-images-manifest.json"
    manifest.write_text(
        json.dumps({"images": [{"image": "amastan/envoy:test"}, {"image": "amastan/sidecar:test"}]}),
        encoding="utf-8",
    )

    def fake_run(cmd, **_k):
        return subprocess.CompletedProcess(
            args=cmd,
            returncode=1,
            stdout="",
            stderr="Cannot connect to the Docker daemon at unix:///var/run/docker.sock",
        )

    monkeypatch.setattr(node_facts.subprocess, "run", fake_run)
    out = node_facts.read_images_loaded(manifest_path=manifest)
    assert out["state"] == "not_known"
    assert out["images_loaded"] is None
    assert out["images_total"] is None


def test_images_n_of_m_only_when_every_image_checked(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """'n of m' only after every inspect completes (present or clearly absent)."""
    manifest = tmp_path / "preloaded-images-manifest.json"
    manifest.write_text(
        json.dumps(
            {
                "images": [
                    {"image": "amastan/envoy:present"},
                    {"image": "amastan/sidecar:missing"},
                ]
            }
        ),
        encoding="utf-8",
    )

    def fake_run(cmd, **_k):
        ref = cmd[-1] if cmd else ""
        if "present" in ref:
            return subprocess.CompletedProcess(args=cmd, returncode=0, stdout="{}", stderr="")
        return subprocess.CompletedProcess(
            args=cmd,
            returncode=1,
            stdout="",
            stderr=f"Error: No such object: {ref}",
        )

    monkeypatch.setattr(node_facts.subprocess, "run", fake_run)
    out = node_facts.read_images_loaded(manifest_path=manifest)
    assert out["state"] == "known"
    assert out["images_loaded"] == 1
    assert out["images_total"] == 2
