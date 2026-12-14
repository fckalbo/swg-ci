"""Appliance lab sim helpers (port collision, orphan test labels)."""

from __future__ import annotations


def session_port_bases_overlap(
    a_http: int,
    a_udp: int,
    a_slots: int,
    b_http: int,
    b_udp: int,
    b_slots: int,
) -> bool:
    """True when HTTP or UDP publish ranges for two stacks would share a host port."""
    a_slots = max(1, min(100, int(a_slots)))
    b_slots = max(1, min(100, int(b_slots)))
    a_http_set = set(range(int(a_http), int(a_http) + a_slots))
    b_http_set = set(range(int(b_http), int(b_http) + b_slots))
    if a_http_set & b_http_set:
        return True
    a_udp_set = set(range(int(a_udp), int(a_udp) + a_slots))
    b_udp_set = set(range(int(b_udp), int(b_udp) + b_slots))
    return bool(a_udp_set & b_udp_set)


def orphan_test_container_labels(*, instance_id: str = "") -> dict[str, str]:
    """Labels for live orphan test; use farm GOBLIN_INSTANCE_ID (not sim env)."""
    labels = {"goblin.session": "gbl_orphan_test"}
    inst = (instance_id or "").strip()
    if inst:
        labels["goblin.sim"] = "1"
        labels["goblin.instance"] = inst
    return labels


ORPHAN_TEST_CONTAINER_NAME = "goblin-gbl_orphan_test"