"""Phase 4 / X1 slice 1: isolation capacity from the box, queue ETA."""

from __future__ import annotations

from pathlib import Path

from sidecar.app.isolate.capacity import HostResources, plan_capacity, queue_eta_seconds, read_host_resources

# The lab appliance during P8: ~33 GB available, 12 cores.
LAB = HostResources(mem_available_mib=33_374, cpu_count=12, load1=1.0)


def test_lab_interactive_matches_p8_order_of_magnitude():
    plan = plan_capacity(LAB, tier="interactive", reserve_mib=12_288, reserve_cpu=4)
    # (33374-12288)//1100 = 19 by RAM; (12-4)/0.5 = 16 by CPU → 16, CPU-bound. Goblin hop allowed 6.
    assert plan["sessions"] == 16 and plan["limited_by"] == "cpu"


def test_safe_view_is_many_times_interactive():
    inter = plan_capacity(LAB, tier="interactive", reserve_mib=12_288, reserve_cpu=4)["sessions"]
    safe = plan_capacity(LAB, tier="safe_view", reserve_mib=12_288, reserve_cpu=4)["sessions"]
    assert safe >= 5 * inter


def test_busy_host_loses_cpu_headroom():
    busy = HostResources(mem_available_mib=33_374, cpu_count=12, load1=10.0)
    assert plan_capacity(busy, tier="interactive", reserve_mib=12_288, reserve_cpu=4)["sessions"] == 4


def test_no_room_is_zero_not_negative():
    tiny = HostResources(mem_available_mib=4_000, cpu_count=2)
    plan = plan_capacity(tiny, tier="interactive", reserve_mib=12_288, reserve_cpu=4)
    assert plan["sessions"] == 0


def test_queue_eta():
    assert queue_eta_seconds(position=0, capacity=4, avg_session_seconds=600) == 0
    assert queue_eta_seconds(position=1, capacity=4, avg_session_seconds=600) == 300
    assert queue_eta_seconds(position=5, capacity=4, avg_session_seconds=600) == 900
    assert queue_eta_seconds(position=1, capacity=0, avg_session_seconds=600) is None


def test_read_proc(tmp_path: Path):
    (tmp_path / "meminfo").write_text("MemTotal: 64000000 kB\nMemAvailable:   34175000 kB\n")
    (tmp_path / "loadavg").write_text("0.52 0.40 0.30 1/200 999\n")
    res = read_host_resources(str(tmp_path))
    assert res.mem_available_mib == 34175000 // 1024 and res.load1 == 0.52
