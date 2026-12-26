"""Ops readiness r1.1.0 row 16 (RULING (CTO) ROW 16 NOTICE PLACE): a restore names what a configuration backup leaves out.

Every restore answer, a full success and a partial one (lists restored, AI policy not), carries
``not_in_backup``: five stable ids, in a fixed order the console builds on. ``warnings`` ends with one
fixed English line saying so. A real restore problem (the count check skipped, no integrity hash, the
AI policy not restored) keeps ``warnings[0]``, because the console toast shows only the first one.
An r1.0.x-shaped bundle (no manifest, no integrity, no bundle_contents, no AI policy) still restores.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest
from fastapi import HTTPException

from sidecar.app import backup_api
from sidecar.app import config as config_mod
from sidecar.app.async_runtime import write_gzip_json_backup
from sidecar.tests.test_restore_atomic import (  # noqa: F401
    BACKUP_POLICIES,
    COUNTS,
    SUPER,
    T,
    _backup_file,
    _request,
    rds,
    trail,
)

IDS = [
    "identity_rules",
    "siem_destination",
    "pagerduty_key",
    "metrics_push_destinations",
    "chat_channels",
]
FIXED = (
    "Configuration backups do not hold person and group web rules, or the SIEM destination, PagerDuty key, "
    "metrics push destinations and chat channels. This restore left them as they are on this appliance."
)
NO_INTEGRITY = "This backup has no integrity.sha256 (made before r1.1.0 integrity): hash verify was skipped."
NO_COUNTS = "This backup has no rule counts (made before r1.1.0): the count check against the manifest was skipped."


async def _restore(name: str) -> Any:
    return await backup_api.restore_backup(
        body=backup_api.RestoreBody(filename=name, confirm=True), request=_request(), principal=SUPER
    )


@pytest.mark.asyncio
async def test_restore_names_what_the_backup_leaves_out_and_puts_the_fixed_line_last(rds, trail, tmp_path, monkeypatch) -> None:
    name = _backup_file(tmp_path, monkeypatch, manifest={"redis_policies": COUNTS})
    out = await _restore(name)
    assert out["status"] == "restored"
    assert out["not_in_backup"] == IDS
    assert out["warnings"][-1] == FIXED
    assert out["warnings"].count(FIXED) == 1
    # The only real problem here (no integrity hash) keeps the toast's warnings[0].
    assert out["warnings"] == [NO_INTEGRITY, FIXED]


@pytest.mark.asyncio
async def test_a_skipped_count_check_stays_ahead_of_the_fixed_line(rds, trail, tmp_path, monkeypatch) -> None:
    name = _backup_file(tmp_path, monkeypatch, manifest=None)
    out = await _restore(name)
    assert out["manifest_check"] == "skipped"
    assert out["warnings"][0] != FIXED
    assert NO_COUNTS in out["warnings"]
    assert out["warnings"].index(NO_COUNTS) < out["warnings"].index(FIXED)
    assert out["warnings"][-1] == FIXED
    assert out["not_in_backup"] == IDS


@pytest.mark.asyncio
async def test_with_no_other_warning_the_fixed_line_is_the_only_one(rds, trail, tmp_path, monkeypatch) -> None:
    monkeypatch.setattr(config_mod, "BACKUP_DIRECTORY", str(tmp_path))
    name = "swg-backup-20261225T090000Z-qa.json.gz"
    payload = backup_api.attach_backup_integrity(
        {"version": 1, "redis_policies": BACKUP_POLICIES, "manifest": {"redis_policies": COUNTS}}
    )
    write_gzip_json_backup(tmp_path / name, payload)
    out = await _restore(name)
    assert out["manifest_check"] == "passed"
    assert out["warnings"] == [FIXED]
    assert out["not_in_backup"] == IDS


@pytest.mark.asyncio
async def test_an_r1_0_shaped_bundle_still_restores(rds, trail, tmp_path, monkeypatch) -> None:
    # r1.0.x: no manifest, no integrity, no bundle_kind / bundle_contents, no AI policy.
    name = _backup_file(tmp_path, monkeypatch, manifest=None)
    out = await _restore(name)
    assert out["status"] == "restored"
    assert out["counts"] == COUNTS
    assert rds.data[T + "swg:blocklist"] == {"pokerstars.com", "thepiratebay.org"}
    assert out["warnings"] == [NO_INTEGRITY, NO_COUNTS, FIXED]
    assert out["not_in_backup"] == IDS


@pytest.mark.asyncio
async def test_a_partial_restore_names_them_too_and_the_ai_policy_problem_comes_first(rds, trail, tmp_path, monkeypatch) -> None:
    monkeypatch.setattr(config_mod, "BACKUP_DIRECTORY", str(tmp_path))
    name = "swg-backup-20261225T091000Z-qa.json.gz"
    payload = backup_api.attach_backup_integrity(
        {
            "version": 1,
            "redis_policies": BACKUP_POLICIES,
            "manifest": {"redis_policies": COUNTS},
            "ai_guard_policy": {"stub": True},
        }
    )
    write_gzip_json_backup(tmp_path / name, payload)

    class _AnyPolicy:
        @staticmethod
        def model_validate(_value: Any) -> None:
            return None

    async def _broken_restore(*_a: Any, **_kw: Any) -> None:
        raise RuntimeError("policy store down")

    monkeypatch.setattr(backup_api, "StoredPolicy", _AnyPolicy)
    monkeypatch.setattr(backup_api.policy_store, "restore_from_backup", _broken_restore)

    try:
        resp = await _restore(name)
    except HTTPException as exc:  # the pre-fix shape: a bare 500 that names nothing
        pytest.fail(f"partial restore answered a bare HTTPException {exc.status_code} without not_in_backup")
    assert resp.status_code == 500
    body = json.loads(resp.body)
    # The detail text is unchanged, so the console's error line reads as before.
    assert body["detail"].startswith("The allow and block lists were restored, but the AI policy in the backup was not")
    assert body["not_in_backup"] == IDS
    assert body["warnings"][0] == body["detail"]
    assert body["warnings"][-1] == FIXED
    # The lists did change: this is a partial restore, not a refusal.
    assert rds.data[T + "swg:blocklist"] == {"pokerstars.com", "thepiratebay.org"}
    assert [r["details"]["state"] for r in trail.rows] == ["started", "failed"]


def test_the_backup_bundle_itself_is_unchanged() -> None:
    """Naming what is left out adds nothing to the bundle."""
    src = Path(backup_api.__file__).read_text(encoding="utf-8")
    start = src.index('"bundle_contents": [')
    block = src[start : src.index("]", start)]
    assert [s.strip().strip('",') for s in block.splitlines()[1:] if s.strip()] == [
        "redis_policies",
        "config_snapshot",
        "admin_audit_export",
        "ai_guard_policy",
        "integrity.sha256",
    ]


# --- FINDING W8-RESTORE-PROBLEM-TONE: the console counts real problems as len(warnings) - 1 -------------------


def _write_bundle(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, *, integrity: bool, counts: bool, ai: bool) -> str:
    monkeypatch.setattr(config_mod, "BACKUP_DIRECTORY", str(tmp_path))
    name = f"swg-backup-20261225T1000{int(integrity)}{int(counts)}{int(ai)}Z-qa.json.gz"
    payload: dict[str, Any] = {"version": 1, "redis_policies": BACKUP_POLICIES}
    if counts:
        payload["manifest"] = {"redis_policies": COUNTS}
    if ai:
        payload["ai_guard_policy"] = {"stub": True}
    if integrity:
        payload = backup_api.attach_backup_integrity(payload)
    write_gzip_json_backup(tmp_path / name, payload)
    return name


def _answer(resp: Any) -> dict[str, Any]:
    """The answer body, whether the route returned a dict (success) or a response (partial)."""
    if isinstance(resp, dict):
        return resp
    return json.loads(resp.body)


@pytest.mark.asyncio
@pytest.mark.parametrize("integrity", [True, False], ids=["hash", "no_hash"])
@pytest.mark.parametrize("counts", [True, False], ids=["counts", "no_counts"])
@pytest.mark.parametrize("ai_fails", [False, True], ids=["clean", "ai_policy_not_restored"])
async def test_every_answer_with_not_in_backup_ends_with_the_fixed_notice_exactly_once(
    rds, trail, tmp_path, monkeypatch, integrity: bool, counts: bool, ai_fails: bool
) -> None:
    if ai_fails:
        class _AnyPolicy:
            @staticmethod
            def model_validate(_value: Any) -> None:
                return None

        async def _broken_restore(*_a: Any, **_kw: Any) -> None:
            raise RuntimeError("policy store down")

        monkeypatch.setattr(backup_api, "StoredPolicy", _AnyPolicy)
        monkeypatch.setattr(backup_api.policy_store, "restore_from_backup", _broken_restore)
    name = _write_bundle(tmp_path, monkeypatch, integrity=integrity, counts=counts, ai=ai_fails)

    try:
        out = _answer(await _restore(name))
    except HTTPException as exc:
        pytest.fail(f"restore answered a bare HTTPException {exc.status_code} without not_in_backup")
    assert out["not_in_backup"] == IDS
    warnings = out["warnings"]
    assert warnings.count(FIXED) == 1
    assert warnings[-1] == FIXED
    real = ([out["detail"]] if ai_fails else []) + ([] if integrity else [NO_INTEGRITY]) + ([] if counts else [NO_COUNTS])
    # Every real problem comes before the notice, so len(warnings) - 1 is the number of real problems.
    assert warnings[:-1] == real
    assert len(warnings) - 1 == len(real)


@pytest.mark.asyncio
async def test_a_refused_restore_carries_neither_the_ids_nor_the_notice(rds, trail, tmp_path, monkeypatch) -> None:
    """No path answers not_in_backup without the notice, or the notice without not_in_backup."""
    bad = {**BACKUP_POLICIES, "blocklist": ["only-one.example"]}
    name = _backup_file(tmp_path, monkeypatch, manifest={"redis_policies": COUNTS}, policies=bad)
    with pytest.raises(HTTPException) as caught:
        await _restore(name)
    assert caught.value.status_code == 400
    assert "not_in_backup" not in str(caught.value.detail)
    assert FIXED not in str(caught.value.detail)
