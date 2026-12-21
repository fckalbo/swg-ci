"""W6F LABA-12 round 4 (CTO 2026-12-21): the licence folder survives a container recreate, the reset
body refuses unknown fields, and a MongoDB that does not answer holds a request up once, not per read.

1. ``/data/license`` (the licence clock copy and the F-036 token file) was a plain folder in the
   container: every deploy recreates the sidecars, so both files were lost. Every edition that runs
   the sidecar (Community, Lite, Standard, HA) now mounts a named volume there. The test merges each
   edition's compose files the way the deploy scripts list them and fails if a sidecar lacks the mount.
2. ``POST /admin/license/clock/reset`` takes ``reason`` plus the declared origin fields (``via``,
   ``os_user``, ``ssh_client``); any other field is refused with 422.
3. With MongoDB down every read of its copy waited up to ``MONGO_TIMEOUT_SECONDS``: ST-09 (a licence
   check plus the clock state) waited twice, and every request that missed the licence cache waited
   again. One wait now covers the next reads for a short time; the copy is asked again after that.
"""

from __future__ import annotations

import re
import time as real_time
from pathlib import Path
from typing import Any

import pytest
import yaml

from sidecar.app.licensing import clock_guard, store
from sidecar.app.licensing.schema import LicenseStatus
from sidecar.tests.test_license_x5 import _clock_client
from sidecar.tests.test_w6f_laba12_licence_clock import DAY, REAL, box  # noqa: F401  (box is a fixture)
from sidecar.tests.test_w6f_laba12_licence_clock_copies import (  # noqa: F401  (copies is a fixture)
    _expired_licence_running,
    _restart,
    copies,
)

ROOT = Path(__file__).resolve().parents[2]
LICENCE_DIR = "/data/license"
REASON = "chrony corrected a clock that ran 20 min ahead"


# --- 1. the licence folder is a named volume in every edition --------------------------------------


class _Tagged:
    """A compose ``!override`` / ``!reset`` value: it replaces what earlier files said."""

    def __init__(self, tag: str, value: Any) -> None:
        self.tag, self.value = tag, value


class _ComposeLoader(yaml.SafeLoader):
    pass


def _tagged(loader: yaml.SafeLoader, node: yaml.Node) -> _Tagged:
    if isinstance(node, yaml.MappingNode):
        value: Any = loader.construct_mapping(node, deep=True)
    elif isinstance(node, yaml.SequenceNode):
        value = loader.construct_sequence(node, deep=True)
    else:
        value = loader.construct_scalar(node)
    return _Tagged(node.tag, value)


for _tag in ("!override", "!reset"):
    _ComposeLoader.add_constructor(_tag, _tagged)


def _target(entry: Any) -> tuple[str, str]:
    """(source, container path) of one short- or long-syntax volume entry."""
    if isinstance(entry, dict):
        return str(entry.get("source") or ""), str(entry.get("target") or "")
    flat = re.sub(r"\$\{[^}]*\}", "VAR", str(entry))
    parts = flat.split(":")
    return (parts[0], parts[1]) if len(parts) > 1 else ("", parts[0])


def _merge(files: list[str]) -> tuple[dict[str, dict[str, tuple[str, str]]], set[str]]:
    """Per sidecar service, the mounts by container path (last file wins); and the declared volumes."""
    mounts: dict[str, dict[str, tuple[str, str]]] = {}
    declared: set[str] = set()
    for rel in files:
        doc = yaml.load((ROOT / rel).read_text(encoding="utf-8"), Loader=_ComposeLoader) or {}
        declared |= set((doc.get("volumes") or {}).keys())
        for name, svc in (doc.get("services") or {}).items():
            if not re.fullmatch(r"sidecar(-[a-z])?", name):
                continue
            if isinstance(svc, _Tagged):
                mounts.pop(name, None)
                svc = svc.value if svc.tag == "!override" else None
            if not isinstance(svc, dict):
                continue
            current = mounts.setdefault(name, {})
            vols = svc.get("volumes")
            if isinstance(vols, _Tagged):
                current.clear()
                vols = vols.value if vols.tag == "!override" else []
            for entry in vols or []:
                source, target = _target(entry)
                read_only = (isinstance(entry, dict) and entry.get("read_only")) or str(entry).endswith(":ro")
                current[target] = (source, "ro" if read_only else "rw")
    return mounts, declared


def _files(argv: str, **subst: str) -> list[str]:
    for key, value in subst.items():
        argv = argv.replace(key, value)
    return re.findall(r"-f (\S+)", argv)


def _script(rel: str) -> str:
    return (ROOT / rel).read_text(encoding="utf-8")


# Overlays the deploy scripts may append after the base argv (modules, HTTPS console, Community clamps,
# ai-guard, Lite pin, inbound mail). Every one is applied: none may drop the licence folder mount.
_OVERLAYS = sorted(str(p.relative_to(ROOT)) for p in (ROOT / "compose/modules").glob("*.yml")) + [
    "compose/admin-ui-https.yml",
    "compose/community/appliance-product-profiles.yml",
    "compose/community/appliance-ai-guard.yml",
    "compose/packs/lite-ml-pin.yml",
    "docker-compose.mail-inbound.yml",
]


def _editions() -> dict[str, list[str]]:
    deploy = _script("scripts/appliance/deploy-appliance.sh")
    layouts = dict(re.findall(r"(?m)^\s+(ha|standard|lite)\)\n\s+printf '%s' ['\"]([^'\"]+)['\"]", deploy))
    assert set(layouts) == {"ha", "standard", "lite"}, layouts
    lab = re.search(r"(?m)^HA_COMPOSE='([^']+)'", _script("scripts/appliance/deploy-lab-appliance-ha.sh"))
    assert lab, "deploy-lab-appliance-ha.sh HA_COMPOSE"
    community = re.search(
        r"community_compose_base_for_layout\(\) \{.*?printf '%s' \"([^\"]+)\"",
        _script("scripts/release/lib-community-compose.sh"),
        re.S,
    )
    assert community, "lib-community-compose.sh base argv"
    out = {
        "HA (lab, deploy-lab-appliance-ha.sh)": _files(lab.group(1)),
        "HA (deploy-appliance.sh ha)": _files(layouts["ha"]),
        "Standard (deploy-appliance.sh standard)": _files(layouts["standard"]),
        "Lite (deploy-appliance.sh lite)": _files(layouts["lite"], **{"${PACK:-lite}": "lite"}),
        "Community image (pack community)": _files(community.group(1), **{"${pack}": "community"}),
        "Community image (pack lite)": _files(community.group(1), **{"${pack}": "lite"}),
    }
    return {name: files + [o for o in _OVERLAYS if o not in files] for name, files in out.items()}


EDITIONS = _editions()


@pytest.mark.parametrize("edition", sorted(EDITIONS))
def test_every_sidecar_of_every_edition_keeps_the_licence_folder_on_a_named_volume(edition: str) -> None:
    mounts, declared = _merge(EDITIONS[edition])
    assert {"sidecar-a", "sidecar-b"} <= set(mounts), (edition, sorted(mounts))
    for name, by_target in sorted(mounts.items()):
        assert LICENCE_DIR in by_target, f"{edition}: {name} does not mount {LICENCE_DIR}"
        source, mode = by_target[LICENCE_DIR]
        assert re.fullmatch(r"[a-z][a-z0-9_-]*", source), f"{edition}: {name} {LICENCE_DIR} from {source!r}"
        assert source in declared, f"{edition}: volume {source} not declared"
        assert mode == "rw", f"{edition}: {name} mounts {LICENCE_DIR} read-only"


def test_every_sidecar_shares_one_licence_volume() -> None:
    """One box, one licence folder: the console sidecars and the classify workers read the same copy."""
    sources = {
        by_target[LICENCE_DIR][0]
        for files in EDITIONS.values()
        for by_target in _merge(files)[0].values()
        if LICENCE_DIR in by_target
    }
    assert len(sources) == 1, sources


def test_the_image_creates_the_licence_folder_private_to_the_sidecar_user() -> None:
    """A new named volume takes the image folder's owner and mode: 10005, 0700. No entrypoint resets it."""
    text = _script("sidecar/Dockerfile")
    runs = re.sub(r"\\\n\s*", " ", text)
    assert re.search(rf"mkdir -p [^\n]*\s{LICENCE_DIR}(\s|$)", runs)
    assert re.search(rf"chown -R 10005:10005 [^\n]*\s{LICENCE_DIR}(\s|$)", runs)
    assert re.search(rf"chmod 0700 {LICENCE_DIR}(\s|$)", runs)
    assert re.search(r"(?m)^USER 10005\s*$", text)
    assert "ENTRYPOINT" not in text


# --- 2. the reset body refuses unknown fields -------------------------------------------------------


@pytest.mark.parametrize("extra", [{"force": True}, {"previous": 0}, {"reason2": "x"}])
def test_the_reset_refuses_a_body_with_an_unknown_field(monkeypatch: pytest.MonkeyPatch, extra) -> None:
    client, _kv, audited = _clock_client(monkeypatch, audit_ok=True)
    r = client.post("/admin/license/clock/reset", json={"reason": REASON, "via": "console", **extra})
    assert r.status_code == 422, r.text
    assert audited == []


@pytest.mark.parametrize(
    "body",
    [
        {"reason": REASON},
        {"reason": REASON, "via": "console"},  # the Licence page
        {"reason": REASON, "via": "cli", "os_user": "alice", "ssh_client": "192.0.2.10"},  # swg-admin
    ],
)
def test_the_reset_takes_what_the_console_and_the_cli_send(monkeypatch: pytest.MonkeyPatch, body) -> None:
    client, _kv, audited = _clock_client(monkeypatch, audit_ok=True)
    r = client.post("/admin/license/clock/reset", json=body)
    assert r.status_code == 200, r.text
    assert len(audited) == 1


# --- 3. a MongoDB that does not answer holds a request up once ---------------------------------------


class _Counting:
    def __init__(self, inner: Any) -> None:
        self.inner, self.calls = inner, 0

    async def find_one(self, *a: Any, **k: Any) -> Any:
        self.calls += 1
        return await self.inner.find_one(*a, **k)

    async def update_one(self, *a: Any, **k: Any) -> Any:
        self.calls += 1
        return await self.inner.update_one(*a, **k)


async def _valid_licence(box) -> None:  # noqa: F811
    box.install(issued_at=REAL - 10 * DAY, expires_at=REAL + 300 * DAY, grace_until=REAL + 330 * DAY)
    assert (await store.resolve_license_context(force_refresh=True)).status == LicenseStatus.ACTIVE


@pytest.mark.asyncio
async def test_st09_waits_for_a_hung_database_once_not_per_read(box, copies, monkeypatch) -> None:  # noqa: F811
    """ST-09 reads the licence (forced) and the clock state; a third read stands for the next request."""
    await _valid_licence(box)
    counting = _Counting(copies.mongo)
    monkeypatch.setattr(clock_guard, "_mongo", lambda: counting)
    copies.mongo.hangs = True
    t0 = real_time.monotonic()
    ctx = await store.resolve_license_context(force_refresh=True)
    state = await clock_guard.clock_state()
    again = await store.resolve_license_context(force_refresh=True)
    elapsed = real_time.monotonic() - t0
    # Redis and the licence folder still answer: the licence stays judged on them.
    assert ctx.status == again.status == LicenseStatus.ACTIVE
    assert state["copies"]["database"] == "unreadable"
    assert counting.calls == 1, f"the hung database was asked {counting.calls} times"
    assert elapsed < 2 * clock_guard.MONGO_TIMEOUT_SECONDS


@pytest.mark.asyncio
async def test_a_database_that_answers_again_is_read_again(box, copies) -> None:  # noqa: F811
    """The pause is short: once it has passed, the database copy is read (and raised) again."""
    await _valid_licence(box)
    copies.mongo.down = True
    await clock_guard.advance_licence_clock()
    assert (await clock_guard.clock_state())["copies"]["database"] == "unreadable"
    copies.mongo.down = False
    box.clock.run(120)
    await clock_guard.advance_licence_clock()
    assert (await clock_guard.clock_state())["copies"]["database"] == "ok"
    assert copies.mongo.mark() >= REAL + 120


@pytest.mark.asyncio
async def test_a_hung_database_never_makes_an_expired_licence_valid(box, copies, monkeypatch) -> None:  # noqa: F811
    """Skipping the database for a moment only drops one copy: the copies that answer still count, and
    with none left the licence cannot be verified (fail closed)."""
    await _expired_licence_running(box, copies)
    copies.mongo.hangs = True
    assert (await store.resolve_license_context(force_refresh=True)).status == LicenseStatus.EXPIRED
    # Every other copy goes, the clock is set back 60 days, the sidecar restarts.
    for key in [k for k in copies.redis.data if k.startswith("swg:license:clock:")]:
        del copies.redis.data[key]
    copies.file.unlink()
    box.clock.reboot(wall=REAL - 60 * DAY)
    _restart(monkeypatch)
    ctx = await store.resolve_license_context(force_refresh=True)
    assert ctx.status == LicenseStatus.UNVERIFIED and not ctx.is_valid
