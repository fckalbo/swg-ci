"""Every compose service started as ``<module>_main:app`` from the sidecar image must have its module
copied into that image (mail engine in Phase 3 and the SaaS posture worker both crash-looped on this)."""

from __future__ import annotations

import re
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]


def test_every_main_entrypoint_is_copied_into_the_sidecar_image():
    dockerfile = (REPO / "sidecar" / "Dockerfile").read_text()
    compose = "\n".join(p.read_text() for p in REPO.glob("docker-compose*.yml"))
    modules = set(re.findall(r"\b([a-z_]+_main):app\b", compose))
    assert modules, "no *_main:app entrypoints found — pattern moved?"
    missing = sorted(m for m in modules if f"COPY sidecar/{m}.py" not in dockerfile)
    assert not missing, f"sidecar/Dockerfile does not COPY: {missing}"


def test_deploy_rebuilds_every_appliance_service_built_from_the_sidecar_image():
    """saas-posture-worker and dlp-engine kept stale images for days because the HA deploy only
    rebuilt a hand-written list. Every appliance service built from sidecar/Dockerfile must be in it
    (mail-engine is rebuilt separately when FF_MAIL_ENGINE_ENABLED)."""
    import yaml

    class _Loader(yaml.SafeLoader):
        pass

    _Loader.add_multi_constructor("!", lambda loader, _s, node: None)
    services = (yaml.load((REPO / "docker-compose.yml").read_text(), Loader=_Loader) or {}).get("services", {})
    built = {
        name
        for name, svc in services.items()
        if isinstance(svc.get("build"), dict)
        and "sidecar/Dockerfile" in str(svc["build"].get("dockerfile", ""))
        and "appliance" in (svc.get("profiles") or [])
    }
    deploy = (REPO / "scripts" / "appliance" / "deploy-lab-appliance-ha.sh").read_text()
    line = next(l for l in deploy.splitlines() if "build sidecar-a" in l)
    missing = sorted(s for s in built if f" {s}" not in f" {line} ")
    assert not missing, f"deploy-lab-appliance-ha.sh does not rebuild: {missing}"
