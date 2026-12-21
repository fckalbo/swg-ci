"""Hunt P2 SIEM round 2: the held-events queue survives a container recreate (update).

Round 1 kept SIEM events that wait for an open circuit in ``/tmp`` inside the sidecar container,
so an update (container recreate) lost them. The queue now lives on the named volume
``siem_export_queue`` mounted on every sidecar of every edition, and every sidecar points
``SIEM_EXPORT_SPILL_PATH`` at it. All sidecars of one appliance share it (the file is locked
with flock), so a leader change between sidecar-a and sidecar-b does not strand events.

Compose merges ``volumes`` and ``environment`` across ``-f`` files, so the mount set in the base
file reaches every edition unless a later file in the argv drops or remaps it. The test checks:
the base file, every edition argv (read from the scripts that build it) starts from the base
file, and no compose file in the repo resets, overrides or remaps it on a sidecar.
"""

from __future__ import annotations

import re
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[2]
VOLUME = "siem_export_queue"
MOUNT = "/var/lib/swg-siem-queue"
SPILL = f"{MOUNT}/export-spill.jsonl"
SIDECARS = ("sidecar", "sidecar-a", "sidecar-b", "sidecar-c", "sidecar-d")


class _TagLoader(yaml.SafeLoader):
    """Safe loader that keeps compose's ``!reset`` / ``!override`` tags visible."""


class _Tagged:
    def __init__(self, tag: str, value) -> None:
        self.tag = tag
        self.value = value


def _tagged(loader: yaml.SafeLoader, tag_suffix: str, node: yaml.Node) -> _Tagged:
    if isinstance(node, yaml.SequenceNode):
        value = loader.construct_sequence(node, deep=True)
    elif isinstance(node, yaml.MappingNode):
        value = loader.construct_mapping(node, deep=True)
    else:
        value = loader.construct_scalar(node)
    return _Tagged(tag_suffix, value)


_TagLoader.add_multi_constructor("!", _tagged)


def _load(path: Path) -> dict:
    return yaml.load(path.read_text(encoding="utf-8"), Loader=_TagLoader) or {}


def _flat(text: str) -> str:
    return re.sub(r"\\\n\s*", " ", text)


def _edition_argvs() -> dict[str, list[str]]:
    """Every product/lab compose argv, read from the scripts that build them."""
    argvs: dict[str, list[str]] = {}
    deploy = _flat((ROOT / "scripts/appliance/deploy-appliance.sh").read_text(encoding="utf-8"))
    for i, m in enumerate(re.finditer(r"printf '%s' ['\"](docker compose [^'\"]+)['\"]", deploy)):
        argv = m.group(1)
        if "${PACK:-lite}" in argv:
            for pack in ("lite", "community"):
                argvs[f"deploy-appliance#{i}-{pack}"] = re.findall(r"-f (\S+)", argv.replace("${PACK:-lite}", pack))
        else:
            argvs[f"deploy-appliance#{i}"] = re.findall(r"-f (\S+)", argv)
    community = _flat((ROOT / "scripts/release/lib-community-compose.sh").read_text(encoding="utf-8"))
    m = re.search(r"community_compose_base_for_layout\(\) \{.*?printf '%s' \"(docker compose [^\"]+)\"", community, re.S)
    assert m, "community compose base argv not found"
    for pack in ("lite", "community"):
        argvs[f"community-{pack}"] = re.findall(r"-f (\S+)", m.group(1).replace("${pack}", pack))
    lab = _flat((ROOT / "scripts/appliance/deploy-lab-appliance-ha.sh").read_text(encoding="utf-8"))
    m = re.search(r"HA_COMPOSE='(docker compose [^']+)'", lab)
    assert m, "lab HA argv not found"
    argvs["lab-ha"] = re.findall(r"-f (\S+)", m.group(1))
    return argvs


def _sidecar_overlay_files() -> list[Path]:
    """Every compose file that may join an edition argv (root files and compose/**)."""
    files = sorted(ROOT.glob("docker-compose*.yml")) + sorted((ROOT / "compose").rglob("*.yml"))
    return [f for f in files if f.is_file()]


def _mounts(svc: dict) -> list[str]:
    vols = svc.get("volumes") or []
    if isinstance(vols, _Tagged):
        vols = vols.value or []
    out = []
    for v in vols:
        if isinstance(v, dict):
            out.append(f"{v.get('source')}:{v.get('target')}")
        else:
            out.append(str(v))
    return out


def _env(svc: dict) -> dict[str, str]:
    env = svc.get("environment") or []
    if isinstance(env, _Tagged):
        env = env.value or []
    if isinstance(env, dict):
        return {str(k): str(v) for k, v in env.items()}
    out = {}
    for item in env:
        k, _, v = str(item).partition("=")
        out[k] = v
    return out


def test_the_image_creates_the_queue_directory_for_the_sidecar_user() -> None:
    runs = _flat((ROOT / "sidecar/Dockerfile").read_text(encoding="utf-8"))
    assert re.search(rf"mkdir -p [^\n]*\s{re.escape(MOUNT)}(\s|$)", runs), f"mkdir {MOUNT}"
    assert re.search(rf"chown -R 10005:10005 [^\n]*\s{re.escape(MOUNT)}(\s|$)", runs), f"chown {MOUNT}"


def test_every_base_sidecar_mounts_the_queue_volume_and_points_the_spill_at_it() -> None:
    model = _load(ROOT / "docker-compose.yml")
    services = model["services"]
    for name in SIDECARS:
        svc = services[name]
        assert f"{VOLUME}:{MOUNT}" in _mounts(svc), f"{name}: {VOLUME}:{MOUNT} missing"
        assert _env(svc).get("SIEM_EXPORT_SPILL_PATH") == SPILL, f"{name}: SIEM_EXPORT_SPILL_PATH != {SPILL}"
    assert VOLUME in (model.get("volumes") or {}), f"volume {VOLUME} not declared"


def test_the_queue_volume_is_its_own_volume() -> None:
    """Not shared with another feature's volume (e.g. a licence data volume)."""
    model = _load(ROOT / "docker-compose.yml")
    for name, svc in model["services"].items():
        for m in _mounts(svc):
            src, _, rest = m.partition(":")
            target = rest.split(":")[0]
            if src == VOLUME:
                assert target == MOUNT, f"{name}: {VOLUME} mounted at {target}"
            if target == MOUNT:
                assert src == VOLUME, f"{name}: {MOUNT} backed by {src}"


def test_every_edition_argv_starts_from_the_base_file() -> None:
    argvs = _edition_argvs()
    assert {"community-lite", "community-community", "lab-ha"} <= set(argvs)
    assert sum(1 for k in argvs if k.startswith("deploy-appliance#")) >= 3, argvs.keys()
    for edition, files in argvs.items():
        assert files and files[0] == "docker-compose.yml", f"{edition}: {files[:2]}"
        for f in files:
            assert (ROOT / f).is_file(), f"{edition}: {f} missing"


def test_no_compose_file_drops_or_remaps_the_queue_on_a_sidecar() -> None:
    files = set(_sidecar_overlay_files())
    for files_in_argv in _edition_argvs().values():
        files.update(ROOT / f for f in files_in_argv)
    checked = 0
    for path in sorted(files):
        services = (_load(path).get("services") or {})
        for name, svc in services.items():
            if not name.startswith("sidecar") or not isinstance(svc, dict):
                continue
            checked += 1
            rel = path.relative_to(ROOT)
            vols = svc.get("volumes")
            env = svc.get("environment")
            if path.name != "docker-compose.yml" or path.parent != ROOT:
                assert not isinstance(vols, _Tagged), f"{rel}:{name}: volumes !{vols.tag} drops the queue mount"
                assert not isinstance(env, _Tagged), f"{rel}:{name}: environment !{env.tag} drops SIEM_EXPORT_SPILL_PATH"
            for m in _mounts(svc):
                src, _, rest = m.partition(":")
                if rest.split(":")[0] == MOUNT:
                    assert src == VOLUME, f"{rel}:{name}: {MOUNT} remapped to {src}"
            spill = _env(svc).get("SIEM_EXPORT_SPILL_PATH")
            assert spill in (None, SPILL), f"{rel}:{name}: SIEM_EXPORT_SPILL_PATH={spill}"
    assert checked > 10, "no sidecar overlay found: the scan is not looking at the compose files"
