"""Role-aware IPv4 pick for the host-agent interface snapshot."""

from swg_host_agent.interface_status import pick_management_ipv4


def test_pick_uses_mgmt_role_not_first_addr() -> None:
    addrs = [
        {"address": "192.168.122.79", "prefix_length": 24, "dynamic": False},
        {"address": "192.168.122.78", "prefix_length": 24, "dynamic": True},
    ]
    picked = pick_management_ipv4(addrs, mgmt_ip="192.168.122.78", data_ip="192.168.122.79")
    assert picked["address"] == "192.168.122.78"


def test_pick_skips_data_role_when_sibling_exists() -> None:
    addrs = [
        {"address": "10.0.0.2", "prefix_length": 24, "dynamic": False},
        {"address": "10.0.0.1", "prefix_length": 24, "dynamic": False},
    ]
    picked = pick_management_ipv4(addrs, data_ip="10.0.0.2")
    assert picked["address"] == "10.0.0.1"


def test_pick_single_addr_unchanged() -> None:
    addrs = [{"address": "10.0.0.2", "prefix_length": 24, "dynamic": False}]
    picked = pick_management_ipv4(addrs, mgmt_ip="10.0.0.1", data_ip="10.0.0.2")
    assert picked["address"] == "10.0.0.2"
