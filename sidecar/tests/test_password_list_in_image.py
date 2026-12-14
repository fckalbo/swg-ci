"""W2-PF6 (F-016 on a box): the common-password list ships in the sidecar image and is never optional.

Proof attempt 3 found ``/app/data/common_passwords.txt`` absent from the image (the Dockerfile copied
``sidecar/app`` but not ``sidecar/data``), and a missing file was read as an empty list, so
``password1234`` was accepted as a console password. These tests pin:

* the path the code reads is a file the sidecar image COPYs from the build context;
* a missing, empty or unreadable list is an error: every password change is refused (422), the sidecar
  still starts and classifies (round 2), logs one ERROR, and the inbox says password checks cannot run;
* every console path that sets a password refuses ``password1234`` (own change, admin create,
  admin reset, forced change after a reset, the on-box recovery CLI).
"""

from __future__ import annotations

import importlib.util
import os
import posixpath
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from sidecar.app import config as config_mod
from sidecar.app import main as app_main
from sidecar.app import password_policy
from sidecar.tests.fake_admin_users import PASSWORD, account, cookie_header, login, session_env

REPO = Path(__file__).resolve().parents[2]
COMMON = "password1234"  # on the shipped list (QA attempt 3 changed an own password to it)
TMP = "winter-tide-console-42"
DOCKERFILES = [p for p in (REPO / "sidecar" / "Dockerfile", REPO / "Dockerfile") if p.is_file()]


def _image_files(dockerfile: Path) -> dict[str, Path]:
    """Image path -> repo file for every COPY from the build context (context = repo root)."""
    workdir = "/"
    out: dict[str, Path] = {}
    for raw in dockerfile.read_text().splitlines():
        line = raw.strip()
        if line.startswith("WORKDIR "):
            workdir = posixpath.normpath(posixpath.join(workdir, line.split(None, 1)[1].strip()))
            continue
        if not line.startswith("COPY ") or "--from" in line:
            continue
        args = [a for a in line.split()[1:] if not a.startswith("--")]
        *srcs, dest = args
        dest_abs = posixpath.normpath(posixpath.join(workdir, dest))
        for src in srcs:
            globbed = any(c in src for c in "*?[")
            matches = sorted(REPO.glob(src)) if globbed else [REPO / src]
            into_dir = globbed or len(srcs) > 1 or dest.endswith("/") or dest in (".", "./")
            for m in matches:
                if m.is_dir():
                    for f in m.rglob("*"):
                        if f.is_file() and "__pycache__" not in f.parts:
                            out[posixpath.join(dest_abs, f.relative_to(m).as_posix())] = f
                elif m.is_file():
                    out[posixpath.join(dest_abs, m.name) if into_dir else dest_abs] = m
    return out


def _list_path_in_image(files: dict[str, Path]) -> str:
    """Where ``password_policy`` looks for the list once it runs from the image."""
    module = Path(password_policy.__file__).resolve()
    module_in_image = next((img for img, src in files.items() if src.resolve() == module), None)
    assert module_in_image, "password_policy.py is not in the image at all"
    rel = Path(os.path.relpath(password_policy._DATA, module.parent)).as_posix()
    return posixpath.normpath(posixpath.join(posixpath.dirname(module_in_image), rel))


@pytest.mark.parametrize("dockerfile", DOCKERFILES, ids=lambda p: str(p.relative_to(REPO)))
def test_the_common_password_list_is_in_the_image_where_the_code_reads_it(dockerfile: Path) -> None:
    files = _image_files(dockerfile)
    want = _list_path_in_image(files)
    assert want in files, (
        f"{dockerfile.relative_to(REPO)} does not put the common-password list at {want}, "
        "where password_policy reads it: every common password would pass on a box"
    )
    shipped = files[want]
    assert shipped.resolve() == Path(password_policy._DATA).resolve()
    lines = [w.strip().lower() for w in shipped.read_text(encoding="utf-8").splitlines()]
    words = {w for w in lines if w and not w.startswith("#")}
    assert COMMON in words and len(words) > 9_000  # pwdb top-10000, case-folded


def test_the_dockerignore_does_not_drop_the_list() -> None:
    ignore = REPO / ".dockerignore"
    rel = Path(password_policy._DATA).resolve().relative_to(REPO).as_posix()
    lines = [l.strip() for l in ignore.read_text().splitlines()] if ignore.is_file() else []
    assert not any(l and not l.startswith("#") and (rel.startswith(l.rstrip("/")) or l in ("*", "**")) for l in lines)


# --- a missing, empty or unreadable list is an error, never an empty list ---


@pytest.fixture
def list_at(monkeypatch: pytest.MonkeyPatch):
    """Point the policy at another list file for one test; the cache is cleared both ways."""

    def _set(path: Path) -> None:
        monkeypatch.setattr(password_policy, "_DATA", path)
        password_policy._common_passwords.cache_clear()

    yield _set
    password_policy._common_passwords.cache_clear()


def _list_error() -> type[Exception]:
    err = getattr(password_policy, "CommonPasswordListError", None)
    assert err is not None, "password_policy has no CommonPasswordListError: a missing list is not an error"
    return err


def test_a_missing_list_is_an_error(list_at, tmp_path: Path) -> None:
    list_at(tmp_path / "absent.txt")
    with pytest.raises(_list_error(), match="common-password list"):
        password_policy.validate_password("an-uncommon-sentence-77", "alice")


def test_an_empty_list_is_an_error(list_at, tmp_path: Path) -> None:
    empty = tmp_path / "common_passwords.txt"
    empty.write_text("# only a comment\n\n", encoding="utf-8")
    list_at(empty)
    with pytest.raises(_list_error()):
        password_policy.validate_password("an-uncommon-sentence-77", "alice")


def test_an_unreadable_list_is_an_error(list_at, tmp_path: Path) -> None:
    folder = tmp_path / "common_passwords.txt"
    folder.mkdir()  # a directory where the file should be: unreadable as a list
    list_at(folder)
    with pytest.raises(_list_error()):
        password_policy.validate_password("an-uncommon-sentence-77", "alice")


def test_a_list_error_refuses_the_password_with_a_clear_message(list_at, tmp_path: Path) -> None:
    list_at(tmp_path / "absent.txt")
    msg = password_policy.check_password_fields("an-uncommon-sentence-77", "alice")
    assert msg and "common-password list" in msg, "a password was allowed with no common-password list"


def test_the_sidecar_starts_without_the_list_classifies_and_refuses_password_changes(
    monkeypatch, tmp_path: Path, list_at, caplog
) -> None:
    """Round 2 (CTO): a password file must never take the gateway down. The sidecar starts, logs one
    ERROR, classify still answers, and a password change is refused with a plain 422."""
    import logging
    from sidecar.app import auth as auth_mod
    from sidecar.tests.test_resilience import _resilience_identity

    monkeypatch.setattr(config_mod, "ADMIN_TWO_STEP_SIGNIN", False)
    from sidecar.tests.conftest import patch_empty_policy_batch

    users = session_env(monkeypatch, tmp_path, [account("nadia", ["policy_editor"])])[1]
    patch_empty_policy_batch(monkeypatch)
    before = users.docs["nadia"]["password_hash"]
    from sidecar.tests.test_classify_branches import _mock_off_network_ml

    _mock_off_network_ml(monkeypatch)  # a benign model score: classify answers on its own
    list_at(tmp_path / "absent.txt")
    caplog.set_level(logging.ERROR)
    # The start log runs when main loads (gunicorn preloads it in the master: once per container,
    # not once per worker); the lifespan must neither raise nor log it again.
    app_main._log_password_list_problem()
    app_main.app.dependency_overrides[auth_mod.get_current_identity] = _resilience_identity
    try:
        with TestClient(app_main.app) as client:
            verdict = client.post("/classify", json={"url": "http://allowed.example", "method": "GET"})
            sid = _sid(client, "nadia")
            change = client.put(
                "/api/user/change-password",
                json={"current_password": PASSWORD, "new_password": "an-uncommon-sentence-77"},
                headers=cookie_header(sid),
            )
    finally:
        app_main.app.dependency_overrides.pop(auth_mod.get_current_identity, None)
    errors = [r for r in caplog.records if r.levelno >= logging.ERROR and "common-password list" in r.getMessage()]
    assert len(errors) == 1, [r.getMessage() for r in caplog.records if r.levelno >= logging.ERROR]
    assert verdict.status_code == 200 and verdict.json()["verdict"] == "allow", verdict.json()
    assert change.status_code == 422 and "common-password list" in change.json()["detail"]
    assert users.docs["nadia"]["password_hash"] == before


def test_the_start_log_runs_at_module_load_not_in_the_lifespan() -> None:
    main_src = (REPO / "sidecar" / "app" / "main.py").read_text(encoding="utf-8")
    assert "\n_log_password_list_problem()\n" in main_src
    lifespan = main_src.split("async def lifespan", 1)[1]
    assert "_log_password_list_problem" not in lifespan and "common_password" not in lifespan


@pytest.mark.asyncio
async def test_the_inbox_says_password_checks_cannot_run_and_clears_when_the_list_is_back(
    monkeypatch, list_at, tmp_path: Path
) -> None:
    from sidecar.app.notifications import inbox

    fired: list[dict] = []
    resolved: list[str] = []

    async def _fire(key, **kwargs):
        fired.append({"key": key, **kwargs})

    async def _resolve(key):
        resolved.append(key)

    monkeypatch.setattr(inbox, "upsert_firing", _fire)
    monkeypatch.setattr(inbox, "resolve", _resolve)

    list_at(tmp_path / "absent.txt")
    await inbox.sync_password_list()
    assert [f["key"] for f in fired] == [inbox.PASSWORD_LIST_KEY] and not resolved
    assert fired[0]["severity"] == "critical"
    title, todo = inbox.GUIDANCE[fired[0]["name"]]
    assert title == "Password checks cannot run: the common-password list is missing"
    assert "refused" in todo and "image" in todo

    # Wired into the one periodic inbox sync (the inbox route runs it).
    fired.clear()
    await inbox.sync_if_due(None, "http://alertmanager.invalid", force=True)
    assert [f["key"] for f in fired if f["key"] == inbox.PASSWORD_LIST_KEY] == [inbox.PASSWORD_LIST_KEY]

    fired.clear()
    resolved.clear()
    list_at(REPO / "sidecar" / "app" / "data" / "common_passwords.txt")
    await inbox.sync_password_list()
    assert not fired and resolved == [inbox.PASSWORD_LIST_KEY]


def test_the_shipped_list_loads() -> None:
    password_policy._common_passwords.cache_clear()
    assert COMMON in password_policy._common_passwords()


# --- every console path that sets a password refuses password1234 ---


@pytest.fixture
def env(monkeypatch: pytest.MonkeyPatch, tmp_path: Path):
    monkeypatch.setattr(config_mod, "ADMIN_TWO_STEP_SIGNIN", False)
    password_policy._common_passwords.cache_clear()
    return session_env(
        monkeypatch,
        tmp_path,
        [account("karim", ["superadmin"]), account("tariq", ["admin"]), account("nadia", ["policy_editor"])],
    )


def _sid(client: TestClient, user: str, password: str = PASSWORD) -> str:
    st, sid = login(client, user, password)
    assert st == 200 and sid
    return sid


@pytest.mark.parametrize("pw", [COMMON, "Password1234"])
def test_own_change_refuses_a_common_password(env, pw: str) -> None:
    users = env[1]
    before = users.docs["nadia"]["password_hash"]
    with TestClient(app_main.app) as client:
        r = client.put(
            "/api/user/change-password",
            json={"current_password": PASSWORD, "new_password": pw},
            headers=cookie_header(_sid(client, "nadia")),
        )
    assert r.status_code == 422 and "too common" in r.json()["detail"]
    assert users.docs["nadia"]["password_hash"] == before


def test_admin_create_refuses_a_common_password(env) -> None:
    users = env[1]
    with TestClient(app_main.app) as client:
        r = client.post(
            "/admin/users",
            json={"username": "samira", "password": COMMON, "roles": ["auditor"]},
            headers=cookie_header(_sid(client, "karim")),
        )
    assert r.status_code == 422 and "too common" in r.text
    assert "samira" not in users.docs


def test_admin_reset_refuses_a_common_password(env) -> None:
    users = env[1]
    before = users.docs["tariq"]["password_hash"]
    with TestClient(app_main.app) as client:
        r = client.put(
            "/admin/users/tariq/password",
            json={"new_password": COMMON},
            headers=cookie_header(_sid(client, "karim")),
        )
    assert r.status_code == 422 and "too common" in r.json()["detail"]
    assert users.docs["tariq"]["password_hash"] == before


def test_forced_change_after_a_reset_refuses_a_common_password(env) -> None:
    users = env[1]
    with TestClient(app_main.app) as client:
        reset = client.put(
            "/admin/users/tariq/password",
            json={"new_password": TMP},
            headers=cookie_header(_sid(client, "karim")),
        )
        assert reset.status_code == 200
        held = users.docs["tariq"]["password_hash"]
        r = client.post(
            "/api/auth/forced-password-change",
            json={"username": "tariq", "current_password": TMP, "new_password": COMMON},
        )
    assert r.status_code == 422 and "too common" in r.json()["detail"]
    assert users.docs["tariq"]["password_hash"] == held


def test_own_change_is_refused_when_the_list_is_missing(env, list_at, tmp_path: Path) -> None:
    """Belt and braces behind the start-up refusal: no list, no password change."""
    users = env[1]
    before = users.docs["nadia"]["password_hash"]
    with TestClient(app_main.app) as client:
        sid = _sid(client, "nadia")
        list_at(tmp_path / "absent.txt")
        r = client.put(
            "/api/user/change-password",
            json={"current_password": PASSWORD, "new_password": "an-uncommon-sentence-77"},
            headers=cookie_header(sid),
        )
        password_policy._common_passwords.cache_clear()
    assert r.status_code == 422 and "common-password list" in r.json()["detail"]
    assert users.docs["nadia"]["password_hash"] == before


def test_the_recovery_cli_refuses_a_common_password() -> None:
    path = REPO / "scripts" / "identity" / "set_admin_password.py"
    spec = importlib.util.spec_from_file_location("set_admin_password_w2pf6", path)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    with pytest.raises(SystemExit):
        mod._check_policy(COMMON, "admin")
