"""W4-RB: appliance runsc install is SHA256-pinned (no curl|sh)."""

from __future__ import annotations

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
ENV = ROOT / "packaging" / "image" / "runsc-versions.env"
SCRIPT = ROOT / "packaging" / "image" / "scripts" / "00b-install-runsc.sh"
PACKER = ROOT / "packaging" / "image" / "packer.pkr.hcl"


def _parse_env(path: Path) -> dict[str, str]:
    out: dict[str, str] = {}
    for line in path.read_text(encoding="utf-8").splitlines():
        raw = line.strip()
        if not raw or raw.startswith("#") or "=" not in raw:
            continue
        k, _, v = raw.partition("=")
        out[k.strip()] = v.strip()
    return out


def test_runsc_versions_env_has_sha256_and_https_url() -> None:
    assert ENV.is_file(), f"missing {ENV}"
    data = _parse_env(ENV)
    assert re.fullmatch(r"[a-f0-9]{64}", data["AMASTAN_RUNSC_SHA256"]), data["AMASTAN_RUNSC_SHA256"]
    assert data["AMASTAN_RUNSC_URL"].startswith("https://")
    assert "gvisor" in data["AMASTAN_RUNSC_URL"]
    assert data["AMASTAN_RUNSC_TARBALL"].endswith(".tar.zstd")
    assert data["AMASTAN_RUNSC_INSTALL_PATH"] == "/usr/local/bin/runsc"


def test_install_script_verifies_sha256_and_registers_runtime() -> None:
    text = SCRIPT.read_text(encoding="utf-8")
    assert "sha256sum" in text
    assert "AMASTAN_RUNSC_SHA256" in text
    assert 'runtimes["runsc"]' in text or "runtimes['runsc']" in text or '"runsc"' in text
    assert "daemon.json" in text
    # Must not pipe a downloaded script into a shell interpreter.
    assert "curl -fsSL" in text  # fetch of pinned tarball only
    assert not re.search(r"curl[^\n]*\|\s*(?:ba)?sh\b", text)
    assert "sha256sum" in text.split("curl -fsSL", 1)[0] or "AMASTAN_RUNSC_SHA256" in text


def test_packer_runs_runsc_install_after_docker() -> None:
    text = PACKER.read_text(encoding="utf-8")
    assert "00-install-docker.sh" in text
    assert "00b-install-runsc.sh" in text
    assert text.index("00-install-docker.sh") < text.index("00b-install-runsc.sh")


def test_packer_runs_runsc_install_after_source_is_staged() -> None:
    # The pin file is read from /opt/amastan, which 02-stage-appliance-tag.sh creates. A real image build
    # failed with "missing //runsc-versions.env" when runsc ran first (Packer uploads the script alone).
    text = PACKER.read_text(encoding="utf-8")
    assert text.index("02-stage-appliance-tag.sh") < text.index("00b-install-runsc.sh")
    script = SCRIPT.read_text(encoding="utf-8")
    assert 'VERSIONS_FILE="/opt/amastan/packaging/image/runsc-versions.env"' in script
    assert "BASH_SOURCE" not in script, "no fallback relative to the Packer-uploaded script"
