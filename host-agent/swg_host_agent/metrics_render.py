"""W9-2: the metrics-push agent configuration, built on the host (design §4.3, §4.6). Standard library only.

The host-agent is installed on its own (``/opt/ai-swg/host-agent``) and cannot import the sidecar, so it
reads the push profiles from ``metrics_push_profiles.json`` next to this file (generated from
``sidecar/app/metrics_profiles.py``; golden-tested) and builds the same remote_write entry as the reference
renderer ``scripts/integrations/prometheus_remote_write.py`` (a host-agent test compares them).
The output is JSON, which Prometheus reads as YAML.
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

SECRETS_IN_CONTAINER = "/etc/prometheus/secrets/remote_write/"
FEDERATE_TARGET = "swg-prometheus:9090"
SCRAPE_INTERVAL = "30s"
PROFILES_FILE = Path(__file__).with_name("metrics_push_profiles.json")


def load_profiles(path: Path = PROFILES_FILE) -> dict[str, Any]:
    return json.loads(path.read_text(encoding="utf-8"))


def relabel_rules(profile: str, profiles: dict[str, Any]) -> list[dict[str, Any]]:
    """keep (exact, escaped names), labeldrop instance, labelkeep (escaped allowed labels)."""
    names = list(profiles["push"][profile])
    labels = sorted({lbl for n in names for lbl in profiles["labels"][n]} - {"instance"} | {"__name__"})
    return [
        {"action": "keep", "source_labels": ["__name__"], "regex": "|".join(re.escape(n) for n in names)},
        {"action": "labeldrop", "regex": "instance"},
        {"action": "labelkeep", "regex": "|".join(re.escape(lbl) for lbl in labels)},
    ]


def remote_write_entry(name: str, url: str, profile: str, profiles: dict[str, Any]) -> dict[str, Any]:
    return {
        "name": name,
        "url": url,
        "follow_redirects": False,
        "authorization": {"type": "Bearer", "credentials_file": f"{SECRETS_IN_CONTAINER}{name}.token"},
        "tls_config": {"ca_file": f"{SECRETS_IN_CONTAINER}{name}.ca.pem", "min_version": "TLS12"},
        "write_relabel_configs": relabel_rules(profile, profiles),
    }


def agent_config(destinations: list[dict[str, Any]], profiles: dict[str, Any]) -> dict[str, Any]:
    """One federate scrape of the union of the destinations' profiles, one remote_write per destination."""
    union = sorted({n for d in destinations for n in profiles["push"][d["profile"]]})
    return {
        "global": {"scrape_interval": SCRAPE_INTERVAL},
        "scrape_configs": [
            {
                "job_name": "amastan-federate",
                "metrics_path": "/federate",
                "honor_labels": True,
                "params": {"match[]": [f'{{__name__="{n}"}}' for n in union]},
                "static_configs": [{"targets": [FEDERATE_TARGET]}],
            }
        ],
        "remote_write": [remote_write_entry(d["name"], d["url"], d["profile"], profiles) for d in destinations],
    }


def dumps(doc: dict[str, Any]) -> str:
    return json.dumps(doc, indent=1) + "\n"
