"""W5-ACCESS-P1 Slice 0 — Pomerium/Keycloak secrets are per-box, never constants."""

from __future__ import annotations

import re
import stat
import subprocess
from pathlib import Path

import pytest

from sidecar.app import config
from sidecar.app.ztna import config_render

ROOT = Path(__file__).resolve().parents[2]

# Historic hard-coded values that must never reappear in product paths.
# Built from parts so this test file itself does not embed the contiguous forbid strings.
FORBIDDEN_LITERALS = tuple(
    "".join(parts)
    for parts in (
        ("YW1hc3Rhbi1sYWItcG9tZXJpdW0t", "c2hhcmVkLTMyYiE="),
        ("YW1hc3Rhbi1sYWItcG9tZXJpdW0t", "Y29va2llLTMyYiE="),
        ("dHartP_Xd9tK1VcOrr4B5Qu-", "aU1P1UzAN25mKVv1n1Y"),
        ("lab-pomerium-", "change-me"),
    )
)

# YAML/env keys that must not carry live values in tracked files.
FORBIDDEN_SECRET_KEYS = (
    "shared_secret",
    "cookie_secret",
    "idp_client_secret",
    "oidc_client_secret",
)

SECRET_KEYS = ("shared_secret", "cookie_secret", "idp_client_secret")

_ALLOWED_SECRET_VALUES = frozenset(
    {
        "REPLACE_VIA_SECRETS_DIR",
        "REPLACE_MGMT_IP",
        "{sec}",
        "{shared}",
        "{cookie}",
        "oidc_client_secret",
        "shared_secret",
        "cookie_secret",
        "idp_client_secret",
    }
)


def _write_secrets(secrets_dir: Path, *, suffix: str = "a") -> dict[str, str]:
    secrets_dir.mkdir(parents=True, exist_ok=True)
    values = {
        "shared_secret": f"fixture-shared-secret-box-{suffix}-0123456789ab==",
        "cookie_secret": f"fixture-cookie-secret-box-{suffix}-0123456789ab==",
        "oidc_client_secret": f"fixture-oidc-client-secret-box-{suffix}-xxxx",
    }
    (secrets_dir / "shared_secret").write_text(values["shared_secret"] + "\n", encoding="utf-8")
    (secrets_dir / "cookie_secret").write_text(values["cookie_secret"] + "\n", encoding="utf-8")
    (secrets_dir / "oidc_client_secret").write_text(values["oidc_client_secret"] + "\n", encoding="utf-8")
    for name in ("shared_secret", "cookie_secret", "oidc_client_secret"):
        (secrets_dir / name).chmod(0o600)
    return values


@pytest.mark.asyncio
async def test_render_refuses_when_secrets_missing(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    out = tmp_path / "out" / "config.yaml"
    monkeypatch.setattr(config, "POMERIUM_CONFIG_PATH", str(out))
    monkeypatch.setattr(config, "POMERIUM_CONFIG_TEMPLATE", "")
    monkeypatch.setattr(config, "POMERIUM_SECRETS_DIR", str(tmp_path / "missing-secrets"))
    monkeypatch.setattr(config, "POMERIUM_OIDC_CLIENT_SECRET", "")
    monkeypatch.setattr(config, "POMERIUM_OIDC_CLIENT_SECRET_FILE", "")
    monkeypatch.setattr(config, "SWG_MGMT_IP", "10.213.0.10")
    monkeypatch.setattr(config, "SWG_DATA_IP", "10.213.0.11")

    async def _empty_apps(**_k):
        return []

    monkeypatch.setattr("sidecar.app.ztna.store.list_apps", _empty_apps)

    with pytest.raises(RuntimeError, match="pomerium_secrets"):
        await config_render.render_pomerium_config(tenant_id="global")
    assert not out.exists()


@pytest.mark.asyncio
async def test_render_uses_secrets_dir_not_constants(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    secrets = tmp_path / "secrets"
    values = _write_secrets(secrets, suffix="a")
    out = tmp_path / "config.yaml"
    monkeypatch.setattr(config, "POMERIUM_CONFIG_PATH", str(out))
    monkeypatch.setattr(config, "POMERIUM_CONFIG_TEMPLATE", "")
    monkeypatch.setattr(config, "POMERIUM_SECRETS_DIR", str(secrets))
    monkeypatch.setattr(config, "POMERIUM_OIDC_CLIENT_SECRET", "")
    monkeypatch.setattr(config, "POMERIUM_OIDC_CLIENT_SECRET_FILE", "")
    monkeypatch.setattr(config, "SWG_MGMT_IP", "10.213.0.10")
    monkeypatch.setattr(config, "SWG_DATA_IP", "10.213.0.11")

    async def _empty_apps(**_k):
        return []

    monkeypatch.setattr("sidecar.app.ztna.store.list_apps", _empty_apps)

    path = await config_render.render_pomerium_config(tenant_id="global")
    assert path == str(out)
    text = out.read_text(encoding="utf-8")
    assert f'shared_secret: "{values["shared_secret"]}"' in text
    assert f'cookie_secret: "{values["cookie_secret"]}"' in text
    assert f'idp_client_secret: "{values["oidc_client_secret"]}"' in text
    for lit in FORBIDDEN_LITERALS:
        assert lit not in text
    mode = stat.S_IMODE(out.stat().st_mode)
    assert mode == 0o600, f"rendered YAML with secrets must be 0600, got {oct(mode)}"


@pytest.mark.asyncio
async def test_two_boxes_render_different_secrets(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    texts: list[str] = []
    for suffix in ("a", "b"):
        box = tmp_path / f"box-{suffix}"
        secrets = box / "secrets"
        _write_secrets(secrets, suffix=suffix)
        out = box / "config.yaml"
        monkeypatch.setattr(config, "POMERIUM_CONFIG_PATH", str(out))
        monkeypatch.setattr(config, "POMERIUM_CONFIG_TEMPLATE", "")
        monkeypatch.setattr(config, "POMERIUM_SECRETS_DIR", str(secrets))
        monkeypatch.setattr(config, "POMERIUM_OIDC_CLIENT_SECRET", "")
        monkeypatch.setattr(config, "POMERIUM_OIDC_CLIENT_SECRET_FILE", "")
        monkeypatch.setattr(config, "SWG_MGMT_IP", "10.213.0.10")
        monkeypatch.setattr(config, "SWG_DATA_IP", "10.213.0.11")

        async def _empty_apps(**_k):
            return []

        monkeypatch.setattr("sidecar.app.ztna.store.list_apps", _empty_apps)
        await config_render.render_pomerium_config(tenant_id="global")
        texts.append(out.read_text(encoding="utf-8"))

    assert texts[0] != texts[1]
    for key in SECRET_KEYS:
        v0 = re.search(rf'(?m)^{key}:\s*"(.*?)"\s*$', texts[0])
        v1 = re.search(rf'(?m)^{key}:\s*"(.*?)"\s*$', texts[1])
        assert v0 and v1
        assert v0.group(1) != v1.group(1)


def _tracked_files() -> list[Path]:
    """Every git-tracked file under the repo root (binary-safe filter applied by caller)."""
    out = subprocess.check_output(
        ["git", "-C", str(ROOT), "ls-files", "-z"],
        text=False,
    )
    rels = [p.decode("utf-8", errors="surrogateescape") for p in out.split(b"\0") if p]
    return [ROOT / rel for rel in rels]


def test_repo_files_have_no_hardcoded_pomerium_secrets() -> None:
    """Repo-wide: every tracked file forbids historic Pomerium secret literals and live key values."""
    for path in _tracked_files():
        if not path.is_file():
            continue
        try:
            text = path.read_text(encoding="utf-8")
        except UnicodeDecodeError:
            continue
        rel = str(path.relative_to(ROOT))
        for lit in FORBIDDEN_LITERALS:
            assert lit not in text, f"{rel} still contains forbidden literal {lit[:20]}…"
        for key in FORBIDDEN_SECRET_KEYS:
            for m in re.finditer(
                rf'(?m)^{re.escape(key)}\s*:\s*["\']([^"\']+)["\']',
                text,
            ):
                val = m.group(1)
                if val in _ALLOWED_SECRET_VALUES or val.startswith("REPLACE_"):
                    continue
                if "fixture-" in val:
                    continue
                # Template interpolations / short tokens are not live secrets.
                if "{" in val or len(val) < 24:
                    continue
                assert False, f"{rel}: tracked file embeds secret-like {key}={val[:24]}…"
