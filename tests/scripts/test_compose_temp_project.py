"""run_compose_config_in_temp_project: a compose render with fixture `.env` / `secrets/*.env`
that never writes in the checkout (W2-K2 host finding: a test wrote its fixture values into the
repository's own secrets files and deleted them; on a lab appliance those are the live ones).

No Docker needed: the docker call is replaced by a recorder that looks at the project directory
it is given. The real renders are in test_compose_certmgmt_network.py.
"""

from __future__ import annotations

import os
import stat
import sys
import tempfile
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts/goblin"))

import compose_config_test as cct  # noqa: E402

ARGV = ["docker", "compose", "--env-file", "/fixture/compose.env", "-f", "docker-compose.yml", "--profile", "appliance"]


def _repo_listing() -> dict[str, tuple]:
    out: dict[str, tuple] = {}
    secrets = ROOT / "secrets"
    for path in [ROOT / ".env", secrets, *(sorted(secrets.iterdir()) if secrets.is_dir() else [])]:
        try:
            st = path.lstat()
        except FileNotFoundError:
            out[str(path.relative_to(ROOT))] = ("absent",)
            continue
        out[str(path.relative_to(ROOT))] = (st.st_mode, st.st_size, st.st_mtime_ns, st.st_ino)
    return out


@pytest.fixture
def calls(monkeypatch):
    seen: list[dict] = []

    def fake_compose(argv, env, cwd):
        project = Path(cwd)
        if project == ROOT:  # run_compose_config: the checkout itself, nothing to inspect
            seen.append({"argv": list(argv), "env": env, "project": project})
            return {"services": {"recorded": {}}}
        secrets = project / "secrets"
        seen.append(
            {
                "argv": list(argv),
                "env": env,
                "project": project,
                "links": {p.name: os.readlink(p) for p in project.iterdir() if p.is_symlink()},
                "own": sorted(p.name for p in project.iterdir() if not p.is_symlink()),
                "dotenv": (project / ".env").read_text(encoding="utf-8") if (project / ".env").is_file() else None,
                "secrets_is_real_dir": secrets.is_dir() and not secrets.is_symlink(),
                "secrets": {
                    p.name: (p.read_text(encoding="utf-8"), stat.S_IMODE(p.lstat().st_mode), p.is_symlink())
                    for p in sorted(secrets.iterdir())
                }
                if secrets.is_dir()
                else {},
                "texts": {
                    p.name: p.read_text(encoding="utf-8")
                    for p in project.iterdir()
                    if p.is_file() and not p.is_symlink() and p.name != ".env"
                },
            }
        )
        return {"services": {"recorded": {}}}

    monkeypatch.setattr(cct, "_compose_config_json", fake_compose)
    return seen


def test_project_is_links_to_the_repository_plus_its_own_dotenv_and_secrets(calls):
    out = cct.run_compose_config_in_temp_project(ARGV, {"X": "1"})
    assert out == {"services": {"recorded": {}}}
    (call,) = calls
    project = call["project"]

    want_links = {p.name: str(p) for p in ROOT.iterdir() if p.name not in (".env", "secrets")}
    assert call["links"] == want_links
    assert "docker-compose.yml" in call["links"] and "compose" in call["links"]
    assert call["own"] == [".env", "secrets"]
    assert call["secrets_is_real_dir"]
    assert call["dotenv"] == ""
    assert call["secrets"] == {name: ("", 0o600, False) for name in sorted(cct.SERVICE_SECRET_FILES)}

    # compose is pointed at the project: global flag right after `compose`, rest unchanged.
    assert call["argv"] == ["docker", "compose", "--project-directory", str(project), *ARGV[2:]]
    assert call["env"] == {"X": "1"}
    # Same last component as the checkout (default project name), under $TMPDIR, not in the checkout.
    assert project.name == ROOT.name
    tmp = Path(tempfile.gettempdir()).resolve()
    assert tmp in project.resolve().parents
    assert ROOT.resolve() not in project.resolve().parents
    # Removed afterwards.
    assert not project.exists() and not project.parent.exists()


def test_fixture_dotenv_and_secrets_are_written_in_the_project_only(calls):
    before = _repo_listing()
    cct.run_compose_config_in_temp_project(
        ARGV,
        {},
        dotenv="# fixture stub\nFIXTURE_KEY=fixture-value\n",
        secrets={"cert-rotator.env": "CERT_ROTATOR_API_TOKEN=fixture-token\n", "extra.env": "A=b\n"},
    )
    (call,) = calls
    assert call["dotenv"] == "# fixture stub\nFIXTURE_KEY=fixture-value\n"
    assert call["secrets"] == {
        "cert-rotator.env": ("CERT_ROTATOR_API_TOKEN=fixture-token\n", 0o600, False),
        "dlp-engine.env": ("", 0o600, False),
        "dlp-worker.env": ("", 0o600, False),
        "extra.env": ("A=b\n", 0o600, False),
        "keycloak-db.env": ("", 0o600, False),
        "keycloak.env": ("", 0o600, False),
        "mail-engine.env": ("", 0o600, False),
        "mongodb.env": ("", 0o600, False),
        "saas-posture-worker.env": ("", 0o600, False),
        "sidecar.env": ("", 0o600, False),
        "siem-exporter.env": ("", 0o600, False),
    }
    assert _repo_listing() == before, "the checkout's .env or secrets/ changed"
    assert not (ROOT / "secrets" / "extra.env").exists()


def test_replace_gives_the_project_an_edited_copy_and_leaves_the_checkout_file(calls):
    original = (ROOT / "docker-compose.yml").read_bytes()
    cct.run_compose_config_in_temp_project(ARGV, {}, replace={"docker-compose.yml": "services: {}\n"})
    (call,) = calls
    assert "docker-compose.yml" not in call["links"]
    assert call["texts"] == {"docker-compose.yml": "services: {}\n"}
    assert (ROOT / "docker-compose.yml").read_bytes() == original


def test_project_is_removed_and_the_checkout_untouched_when_the_render_fails(monkeypatch):
    seen: list[Path] = []

    def failing(argv, env, cwd):
        seen.append(Path(cwd))
        raise RuntimeError("docker compose config failed")

    monkeypatch.setattr(cct, "_compose_config_json", failing)
    before = _repo_listing()
    with pytest.raises(RuntimeError):
        cct.run_compose_config_in_temp_project(ARGV, {}, secrets={"sidecar.env": "A=b\n"})
    assert seen and not seen[0].exists() and not seen[0].parent.exists()
    assert _repo_listing() == before
    # Removing the project removed links, not what they point at.
    assert (ROOT / "docker-compose.yml").is_file() and (ROOT / "scripts/goblin/compose_config_test.py").is_file()


@pytest.mark.parametrize(
    "argv, kwargs",
    [
        (["podman", "compose", "-f", "docker-compose.yml"], {}),
        (["docker", "compose", "--project-directory", "/somewhere", "-f", "docker-compose.yml"], {}),
        (["docker", "compose", "--project-directory=/somewhere", "-f", "docker-compose.yml"], {}),
        (ARGV, {"secrets": {"../outside.env": "A=b\n"}}),
        (ARGV, {"secrets": {"sub/dir.env": "A=b\n"}}),
        (ARGV, {"replace": {"compose/packs/lite-pack.yml": "services: {}\n"}}),
        (ARGV, {"replace": {".env": "A=b\n"}}),
        (ARGV, {"replace": {"no-such-top-level-file.yml": "services: {}\n"}}),
    ],
)
def test_refuses_what_it_cannot_isolate(calls, argv, kwargs):
    before = _repo_listing()
    with pytest.raises(ValueError):
        cct.run_compose_config_in_temp_project(argv, {}, **kwargs)
    assert not calls
    assert _repo_listing() == before


def test_existing_callers_still_render_in_the_checkout_with_their_argv(calls):
    """run_compose_config is unchanged for its callers: same argv, the checkout as directory."""
    secrets_before = {k: v for k, v in _repo_listing().items() if k.startswith("secrets")}
    out = cct.run_compose_config(ARGV, {"X": "1"})
    assert out == {"services": {"recorded": {}}}
    (call,) = calls
    assert call["argv"] == ARGV
    assert call["project"] == ROOT
    assert call["env"] == {"X": "1"}
    assert {k: v for k, v in _repo_listing().items() if k.startswith("secrets")} == secrets_before
