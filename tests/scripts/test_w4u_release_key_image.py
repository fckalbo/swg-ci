"""W4-U signed offline updates on built images: pinned cosign + release public key wired into the image.

Proof33 reading (CTO-verified): no image installed /etc/amastan/release/cosign.pub or cosign, so every
update was refused (fail-closed, unusable). The verifier also ran a script found from the caller's working
directory before cosign on PATH (amastan-priv is root). These tests keep the image, CI and Go in step.
"""

from __future__ import annotations

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
ENV = ROOT / "packaging/image/cosign-versions.env"
SCRIPT = ROOT / "packaging/image/scripts/00c-install-cosign.sh"
PACKER = ROOT / "packaging/image/packer.pkr.hcl"
INSTALL01 = ROOT / "packaging/image/scripts/01-install-amastan-host.sh"
WORKFLOW = ROOT / ".github/workflows/test.yml"
PATHS_GO = ROOT / "appliance-cli/internal/update/paths.go"
UPDATE_DIR = ROOT / "appliance-cli/internal/update"
SOURCE_PATHS = ROOT / "packaging/image/amastan-source-paths.txt"
UPDATE_API = ROOT / "sidecar/app/update_api.py"


def _parse_env(path: Path) -> dict[str, str]:
    out: dict[str, str] = {}
    for line in path.read_text(encoding="utf-8").splitlines():
        raw = line.strip()
        if not raw or raw.startswith("#") or "=" not in raw:
            continue
        k, _, v = raw.partition("=")
        out[k.strip()] = v.strip()
    return out


def _go_const(name: str) -> str:
    m = re.search(rf'^\s*{name}\s*=\s*"([^"]+)"', PATHS_GO.read_text(encoding="utf-8"), re.M)
    assert m, f"{name} not found in {PATHS_GO}"
    return m.group(1)


def test_cosign_pin_is_complete_and_matches_ci() -> None:
    env = _parse_env(ENV)
    ver, url, sha = env["AMASTAN_COSIGN_VERSION"], env["AMASTAN_COSIGN_URL"], env["AMASTAN_COSIGN_SHA256"]
    assert re.fullmatch(r"v\d+\.\d+\.\d+", ver), ver
    assert re.fullmatch(r"[a-f0-9]{64}", sha), sha
    assert url == f"https://github.com/sigstore/cosign/releases/download/{ver}/cosign-linux-amd64", url
    # CI installs cosign for the update signature tests: the image must run the same binary.
    wf = WORKFLOW.read_text(encoding="utf-8")
    ci_vers = re.findall(r"^\s*COSIGN_VERSION:\s*(\S+)\s*$", wf, re.M)
    ci_shas = re.findall(r"^\s*COSIGN_LINUX_AMD64_SHA256:\s*([a-f0-9]{64})\s*$", wf, re.M)
    assert ci_vers and set(ci_vers) == {ver}, (ci_vers, ver)
    assert ci_shas and set(ci_shas) == {sha}, (ci_shas, sha)


def test_install_script_pins_path_and_checks_sha_before_install() -> None:
    text = SCRIPT.read_text(encoding="utf-8")
    m = re.search(r"^INSTALL_PATH=(\S+)$", text, re.M)
    assert m and m.group(1) == _go_const("BinCosign") == "/usr/local/bin/cosign"
    assert 'VERSIONS_FILE="/opt/amastan/packaging/image/cosign-versions.env"' in text
    assert "BASH_SOURCE" not in text, "no fallback relative to the Packer-uploaded script"
    assert not re.search(r"curl[^\n]*\|\s*(?:ba)?sh\b", text), "never pipe a download into a shell"
    sha_check = text.index('if [[ $got != "$AMASTAN_COSIGN_SHA256" ]]')
    install = text.index('install -m 0755 -o root -g root "$STAGE" "$INSTALL_PATH"')
    assert sha_check < install, "SHA-256 must be checked before cosign is installed"
    assert "GitVersion:" in text and '"$AMASTAN_COSIGN_VERSION"' in text, "installed version must equal the pin"
    assert "/tmp" not in text, "the installed OS mounts /tmp noexec: stage under /var/lib/amastan-build"


def test_packer_installs_cosign_after_source_and_before_key() -> None:
    text = PACKER.read_text(encoding="utf-8")
    stage = text.index('"packaging/image/scripts/02-stage-appliance-tag.sh"')
    cosign = text.index('"packaging/image/scripts/00c-install-cosign.sh"')
    host = text.index('"packaging/image/scripts/01-install-amastan-host.sh"')
    sanitize = text.index('"packaging/image/scripts/99-sanitize.sh"')
    assert stage < cosign < host < sanitize
    paths = SOURCE_PATHS.read_text(encoding="utf-8").splitlines()
    assert "packaging/image/cosign-versions.env" in paths


def test_release_key_path_is_the_same_everywhere() -> None:
    pinned = _go_const("PinnedCosignPub")
    assert pinned == "/etc/amastan/release/cosign.pub"
    assert f"RELEASE_PUB_DEST={pinned}" in INSTALL01.read_text(encoding="utf-8")
    assert f'PINNED_COSIGN_PUB = "{pinned}"' in UPDATE_API.read_text(encoding="utf-8")


def test_update_verifier_never_from_path_or_working_directory() -> None:
    for go in sorted(UPDATE_DIR.glob("*.go")):
        if go.name.endswith("_test.go"):
            continue
        text = go.read_text(encoding="utf-8")
        assert 'exec.Command("cosign"' not in text, f"{go.name}: cosign looked up on PATH"
        assert "verify-release-signature.sh" not in text, f"{go.name}: verify script from the working directory"
        assert "os.Getwd()" not in text, f"{go.name}: update must not resolve anything from the working directory"
    deps = (UPDATE_DIR / "deps.go").read_text(encoding="utf-8")
    assert "cosignVerifyBlob(BinCosign, " in deps


if __name__ == "__main__":  # CI runs this file without pytest (supply-chain-gates job).
    for _name, _fn in sorted(globals().items()):
        if _name.startswith("test_") and callable(_fn):
            _fn()
            print(f"OK {_name}")
