"""Desired-state browser policy keys (proxy / DoH). Not installers."""

from __future__ import annotations


def browser_policy_keys(*, gateway: bool) -> dict[str, dict[str, object]]:
    """Edge/Chrome plus Firefox and Brave — same SWG intent (DoH off, honor proxy)."""
    doh_off = "off"
    return {
        "edge": {
            "ProxySettings": 1 if gateway else 0,
            "DnsOverHttpsMode": doh_off,
        },
        "chrome": {
            "DnsOverHttpsMode": doh_off,
        },
        "firefox": {
            "DnsOverHttpsMode": doh_off,
            "DNSOverHTTPS": '{"Enabled":false,"Locked":true}',
        },
        "brave": {
            "DnsOverHttpsMode": doh_off,
        },
    }
