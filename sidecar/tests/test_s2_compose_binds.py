"""S-2 compose/HAProxy honesty without importing the FastAPI app."""

from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


def test_s2_lab_binds_8002_and_haproxy_tls_targets_it() -> None:
    lab = (ROOT / "docker-compose.lab-appliance.yml").read_text(encoding="utf-8")
    assert lab.count("--bind 0.0.0.0:8002") >= 2
    assert "${SWG_DATA_IP:-192.168.122.79}:8010:8001" in lab
    hap = (ROOT / "config" / "haproxy.cfg").read_text(encoding="utf-8")
    assert "sidecar-a:8002" in hap
    assert "sidecar-b:8002" in hap
    assert "sidecar-a:8001" not in hap
    std = (ROOT / "config" / "haproxy" / "haproxy-standard.cfg").read_text(encoding="utf-8")
    assert "sidecar-a:8002" in std
