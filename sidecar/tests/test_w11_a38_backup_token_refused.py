"""W11 A38 (B-160): console API tokens are refused on backup create, download, upload, verify and restore.

Same rule as updates (W4-U): making, downloading, uploading, checking or restoring a configuration
backup is a superadmin's own act at the console. A superadmin API token gets 403 ("interactive")
before the handler runs: no backup file, no trail row, no metadata row, no Redis change.
``POST /api/backup/verify`` is refused too: it reads and parses the backup content on disk and writes
two trail rows (``backup_api.py`` ``verify_backup``). ``GET /api/backups`` returns metadata only (file
name, size, counts, hash, author; no content, no secret) and stays token-readable.
The same superadmin signed in interactively still passes the gate.
"""

from __future__ import annotations

from pathlib import Path
from unittest.mock import AsyncMock

import pytest
from fastapi.testclient import TestClient

from sidecar.app import backup_api as backup_mod
from sidecar.app import config as config_mod
from sidecar.app import database as database_mod
from sidecar.app import main as app_main
from sidecar.app.api_tokens import path_requires_interactive_session
from sidecar.app.totp_auth import totp_at
from sidecar.tests.fake_admin_users import account, cookie_header, login, session_env
from sidecar.tests.test_api_tokens import FakeApiTokens
from sidecar.tests.test_backup_rbac_superadmin_only_w4b import _SEED_NAME, _seed_backup_file
from sidecar.tests.test_backup_upload_integrity_w4b import EMPTY_POLICIES, _gz_bytes, _meta_coll, _valid_backup_payload

SECRET = "JBSWY3DPEHPK3PXP"
REFUSED = (
    "/api/backup/create",
    f"/api/backup/download/{_SEED_NAME}",
    "/api/backup/upload",
    "/api/backup/verify",
    "/api/backup/restore",
)


@pytest.fixture
def env(monkeypatch: pytest.MonkeyPatch, tmp_path: Path):
    monkeypatch.setattr(config_mod, "ADMIN_TWO_STEP_SIGNIN", True)
    redis, _users, audit, _inbox = session_env(
        monkeypatch, tmp_path, [account("root", ["superadmin"], totp_secret=SECRET)]
    )
    store = FakeApiTokens()
    monkeypatch.setattr(
        database_mod,
        "authenticated_collection",
        lambda name: store if name == "api_tokens" else None,
    )
    backups = tmp_path / "backups"
    backups.mkdir()
    monkeypatch.setattr(config_mod, "BACKUP_DIRECTORY", str(backups))
    monkeypatch.setattr(config_mod, "WHITELIST_LOCAL_ENABLED", False)
    monkeypatch.setattr(config_mod, "BLOCKLIST_LOCAL_ENABLED", False)
    meta = _meta_coll()
    monkeypatch.setattr(database_mod, "backups_meta_collection", meta)
    monkeypatch.setattr(backup_mod, "_collect_redis_policies", AsyncMock(return_value=dict(EMPTY_POLICIES)))
    seed = _seed_backup_file(backups)
    return redis, audit, meta, backups, seed


def _token(client: TestClient) -> str:
    st, sid = login(client, "root", totp_code=totp_at(SECRET))
    assert st == 200 and sid
    created = client.post(
        "/admin/api-tokens",
        json={"name": "auto", "role": "superadmin", "expires_in_days": 30},
        headers=cookie_header(sid),
    )
    assert created.status_code == 200, created.text
    client.cookies.clear()
    return created.json()["token"]


def _call(client: TestClient, path: str, headers: dict[str, str]):
    if path == "/api/backup/create":
        return client.post(path, headers=headers)
    if path.startswith("/api/backup/download/"):
        return client.get(path, headers=headers)
    if path == "/api/backup/upload":
        files = {"file": ("swg-backup-20261224T000000Z-up.json.gz", _gz_bytes(_valid_backup_payload()), "application/gzip")}
        return client.post(path, files=files, headers=headers)
    if path == "/api/backup/verify":
        return client.post(path, json={"filename": _SEED_NAME}, headers=headers)
    return client.post(path, json={"filename": _SEED_NAME, "confirm": True}, headers=headers)


def test_backup_routes_are_interactive_only() -> None:
    for path in REFUSED:
        assert path_requires_interactive_session(path), path
    # The metadata list stays token-readable (the prefix must not swallow it).
    assert not path_requires_interactive_session("/api/backups")


def test_superadmin_api_token_refused_on_every_backup_route(env) -> None:
    redis, audit, meta, backups, seed = env
    seed_bytes = seed.read_bytes()
    with TestClient(app_main.app) as client:
        hdr = {"Authorization": f"Bearer {_token(client)}"}
        trail_before = len(audit.rows)
        redis_before = (dict(redis.kv), {k: set(v) for k, v in redis.sets.items()}, dict(redis.hashes))

        got = {path: _call(client, path, hdr) for path in REFUSED}

        assert {p: r.status_code for p, r in got.items()} == {p: 403 for p in REFUSED}
        for path, r in got.items():
            assert "interactive" in r.json()["detail"], (path, r.text)
        # Nothing ran: no file made or uploaded, the seed untouched, no metadata row, no backup trail row.
        assert sorted(p.name for p in backups.iterdir()) == [_SEED_NAME]
        assert seed.read_bytes() == seed_bytes
        assert meta._docs == []
        new_rows = audit.rows[trail_before:]
        assert not [row for row in new_rows if str(row.get("action", "")).startswith("backup")]
        assert (dict(redis.kv), {k: set(v) for k, v in redis.sets.items()}, dict(redis.hashes)) == redis_before

        # The metadata list is still readable with the token.
        listed = client.get("/api/backups", headers=hdr)
        assert listed.status_code == 200, listed.text


def test_interactive_superadmin_session_still_passes(env) -> None:
    _redis, audit, _meta, _backups, seed = env
    with TestClient(app_main.app) as client:
        st, sid = login(client, "root", totp_code=totp_at(SECRET))
        assert st == 200 and sid
        r = client.get(f"/api/backup/download/{_SEED_NAME}", headers=cookie_header(sid))
        assert r.status_code == 200, r.text
        assert r.content == seed.read_bytes()
        v = client.post("/api/backup/verify", json={"filename": _SEED_NAME}, headers=cookie_header(sid))
        assert v.status_code == 200, v.text
        assert v.json()["status"] == "ok"
        assert {"backup_download", "backup_verify"} <= {row.get("action") for row in audit.rows}
