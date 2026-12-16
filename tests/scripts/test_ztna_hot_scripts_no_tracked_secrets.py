"""P1: ZTNA hot-apply scripts must never write secrets into tracked files.

Runs each of:
  apply-ztna-pomerium-oidc-client.sh
  apply-ztna-auth-split-hot.sh
  apply-ztna-oidc-issuer-hot.sh
against a temp tree with stubs (no Keycloak/Docker/network). Asserts:
  - tracked config/pomerium/config.yaml is byte-identical before/after
  - the fixture secret value never appears in any tracked file
  - runtime data/pomerium/config.yaml may hold the secret and is mode 0600
"""

from __future__ import annotations

import hashlib
import os
import shutil
import stat
import subprocess
import textwrap
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
BASH = shutil.which("bash")
SCRIPTS = (
    "scripts/appliance/apply-ztna-pomerium-oidc-client.sh",
    "scripts/appliance/apply-ztna-auth-split-hot.sh",
    "scripts/appliance/apply-ztna-oidc-issuer-hot.sh",
)

TEMPLATE = textwrap.dedent(
    """\
    address: ":443"
    certificate_file: "/pomerium/tls/tls.crt"
    certificate_key_file: "/pomerium/tls/tls.key"
    authenticate_service_url: "https://ztna-auth.lab:8445"
    shared_secret: "REPLACE_VIA_SECRETS_DIR"
    cookie_secret: "REPLACE_VIA_SECRETS_DIR"
    idp_provider: oidc
    idp_provider_url: "http://REPLACE_MGMT_IP:8090/realms/ai-swg"
    idp_client_id: pomerium
    idp_client_secret: "REPLACE_VIA_SECRETS_DIR"
    cookie_name: "_amastan_ztna"
    cookie_expire: 1h

    routes:
      - from: "https://ztna-app.lab:8445/timesheets"
        to: "http://ztna-demo-app:80"
        pass_identity_headers: true
        allowed_users:
          - "ztna.member@corp.amastan.local"
    """
)

FIXTURE_SECRET = "fixture-oidc-client-secret-hot-script-test-xxxx"


@pytest.fixture
def box(tmp_path: Path) -> Path:
    root = tmp_path / "appliance"
    # Layout matching the real repo paths the scripts expect.
    (root / "scripts/appliance").mkdir(parents=True)
    (root / "scripts/identity").mkdir(parents=True)
    (root / "config/pomerium/secrets").mkdir(parents=True)
    (root / "data/pomerium").mkdir(parents=True)
    (root / "config/dynamic").mkdir(parents=True)
    (root / "bin").mkdir(parents=True)

    for rel in SCRIPTS:
        shutil.copy(ROOT / rel, root / rel)
    # Shared owner-only writer the scripts import (scripts/appliance/lib/secret_write.py).
    (root / "scripts/appliance/lib").mkdir(parents=True)
    shutil.copy(ROOT / "scripts/appliance/lib/secret_write.py", root / "scripts/appliance/lib/secret_write.py")
    # auth-split nests oidc-client; keep both present.
    assert (root / SCRIPTS[0]).is_file()

    # Stub Keycloak configurator — never talks to the network.
    (root / "scripts/identity/keycloak_configure_pomerium.py").write_text(
        "#!/usr/bin/env python3\nimport sys\nprint('stub keycloak ok')\nsys.exit(0)\n",
        encoding="utf-8",
    )
    os.chmod(root / "scripts/identity/keycloak_configure_pomerium.py", 0o755)

    # Stub docker + curl on PATH (scripts recreate/probe after YAML rewrite).
    docker = root / "bin" / "docker"
    docker.write_text(
        textwrap.dedent(
            """\
            #!/usr/bin/env bash
            set -euo pipefail
            # Accept compose recreate and alpine cat/cp helpers without side effects.
            exit 0
            """
        ),
        encoding="utf-8",
    )
    os.chmod(docker, 0o755)
    curl = root / "bin" / "curl"
    curl.write_text(
        textwrap.dedent(
            """\
            #!/usr/bin/env bash
            # Emit a successful probe code when -w '%{http_code}' is used.
            if [[ "$*" == *"%{http_code}"* ]]; then
              printf '200'
            fi
            exit 0
            """
        ),
        encoding="utf-8",
    )
    os.chmod(curl, 0o755)
    # Do not wait on lab recreate/probe sleeps inside the fixture.
    sleep = root / "bin" / "sleep"
    sleep.write_text("#!/usr/bin/env bash\nexit 0\n", encoding="utf-8")
    os.chmod(sleep, 0o755)

    tracked = root / "config/pomerium/config.yaml"
    tracked.write_text(TEMPLATE, encoding="utf-8")
    # Runtime starts as a copy (as on a fresh box before first render).
    (root / "data/pomerium/config.yaml").write_text(TEMPLATE, encoding="utf-8")
    os.chmod(root / "data/pomerium/config.yaml", 0o600)

    secrets = root / "config/pomerium/secrets"
    (secrets / "oidc_client_secret").write_text(FIXTURE_SECRET + "\n", encoding="utf-8")
    (secrets / "shared_secret").write_text("fixture-shared-secret-hot-script-0123456789ab==\n", encoding="utf-8")
    (secrets / "cookie_secret").write_text("fixture-cookie-secret-hot-script-0123456789ab==\n", encoding="utf-8")
    for name in ("oidc_client_secret", "shared_secret", "cookie_secret"):
        os.chmod(secrets / name, 0o600)
    # Legacy mirror path (also untracked in real tree).
    legacy = root / "config/pomerium/oidc-client-secret"
    legacy.write_text(FIXTURE_SECRET + "\n", encoding="utf-8")
    os.chmod(legacy, 0o600)

    (root / "config/dynamic/appliance-lan-ip.env").write_text(
        "SWG_DATA_IP=10.213.0.11\nSWG_MGMT_IP=10.213.0.10\n",
        encoding="utf-8",
    )
    return root


def _tracked_snapshot(root: Path) -> dict[str, str]:
    """Files treated as tracked for this fixture (never receive secrets)."""
    paths = [
        root / "config/pomerium/config.yaml",
        root / "scripts/appliance/apply-ztna-pomerium-oidc-client.sh",
        root / "scripts/appliance/apply-ztna-auth-split-hot.sh",
        root / "scripts/appliance/apply-ztna-oidc-issuer-hot.sh",
        root / "scripts/identity/keycloak_configure_pomerium.py",
    ]
    out: dict[str, str] = {}
    for p in paths:
        if p.is_file():
            out[str(p.relative_to(root))] = hashlib.sha256(p.read_bytes()).hexdigest()
    return out


def _run(root: Path, script_rel: str) -> subprocess.CompletedProcess[str]:
    env = {
        **os.environ,
        "PATH": f"{root / 'bin'}:{os.environ.get('PATH', '')}",
        "KEYCLOAK_ADMIN_PASSWORD": "not-a-real-password",
        "SWG_DATA_IP": "10.213.0.11",
        "SWG_MGMT_IP": "10.213.0.10",
        "POMERIUM_SECRETS_DIR": str(root / "config/pomerium/secrets"),
    }
    return subprocess.run(
        [BASH, str(root / script_rel)],
        cwd=root,
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )


def _assert_no_secret_in_tracked(root: Path, before: dict[str, str]) -> None:
    after = _tracked_snapshot(root)
    assert after == before, f"tracked file(s) changed: {set(after) ^ set(before) or 'content drift'}"
    for rel, _digest in after.items():
        text = (root / rel).read_text(encoding="utf-8")
        assert FIXTURE_SECRET not in text, f"secret leaked into tracked {rel}"
    # Explicit primary finding: template YAML untouched and secret-free.
    tracked_yaml = root / "config/pomerium/config.yaml"
    assert FIXTURE_SECRET not in tracked_yaml.read_text(encoding="utf-8")
    assert 'idp_client_secret: "REPLACE_VIA_SECRETS_DIR"' in tracked_yaml.read_text(encoding="utf-8")


@pytest.mark.parametrize("script_rel", SCRIPTS)
def test_hot_script_does_not_write_secret_into_tracked_files(box: Path, script_rel: str) -> None:
    before = _tracked_snapshot(box)
    result = _run(box, script_rel)
    assert result.returncode == 0, result.stdout + "\n" + result.stderr
    _assert_no_secret_in_tracked(box, before)

    runtime = box / "data/pomerium/config.yaml"
    assert runtime.is_file()
    runtime_text = runtime.read_text(encoding="utf-8")
    # OIDC client / auth-split / issuer inject the secret into runtime when present.
    assert FIXTURE_SECRET in runtime_text
    mode = stat.S_IMODE(runtime.stat().st_mode)
    assert mode == 0o600, f"runtime YAML with secrets must be 0600, got {oct(mode)}"


def test_no_script_writes_pomerium_config_world_readable() -> None:
    """The Pomerium runtime config can hold secrets (OIDC client, shared/cookie): never chmod 644 it (CTO, r2 residual P2)."""
    import re
    from pathlib import Path

    root = Path(__file__).resolve().parents[2]
    bad = []
    for path in sorted((root / "scripts").rglob("*")):
        if not path.is_file() or path.suffix not in {".sh", ".py", ""}:
            continue
        try:
            text = path.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        for n, line in enumerate(text.splitlines(), 1):
            if "config.yaml" in line and re.search(r"chmod\s+0?644", line):
                bad.append(f"{path.relative_to(root)}:{n}")
    assert bad == [], "Pomerium config written world-readable: " + ", ".join(bad)
