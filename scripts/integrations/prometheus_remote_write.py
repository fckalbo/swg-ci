#!/usr/bin/env python3
"""W9-2: the reference remote_write renderer (design §4.3).

``render_remote_write(destinations, *, data_cidrs=())`` returns the ``remote_write:`` section and
``render_agent_config(destinations, *, data_cidrs=())`` the whole metrics-push agent configuration. Both
refuse (``RemoteWriteRenderError``, a ``ValueError``) before rendering anything when a destination:

* has an unknown key, or a key named like ``*skip*``, ``*insecure*`` or ``*verify*``;
* has a name that is not ``^[a-z0-9][a-z0-9-]{0,62}$`` (it becomes a file name);
* has a URL the custody rule refuses (``sidecar/app/metrics_custody.py``: https only; loopback,
  link-local, unspecified, data-plane and appliance container addresses, IPv4-mapped included;
  ``localhost``; non-canonical numeric hosts);
* has an empty or invalid CA PEM;
* has a ``credentials_file`` other than ``/etc/prometheus/secrets/remote_write/<name>.token``.

The entry comes from ``monitoring/prometheus/remote-write.yml.tpl``; the filter (exact escaped ``keep``,
``labeldrop instance``, ``labelkeep``) and the agent configuration come from the host-agent's
``metrics_render`` so the reference and the agent cannot differ. TLS verification cannot be turned off.
"""

from __future__ import annotations

import json
import posixpath
import sys
from pathlib import Path
from string import Template
from typing import Any

import yaml

ROOT = Path(__file__).resolve().parents[2]
for _p in (str(ROOT), str(ROOT / "host-agent")):
    if _p not in sys.path:
        sys.path.insert(0, _p)

from cryptography import x509  # noqa: E402

from sidecar.app.metrics_custody import refused_url_reason, valid_name  # noqa: E402
from sidecar.app.metrics_profiles import EXPORT_LABELS, PROFILES, PUSH_PROFILES  # noqa: E402
from swg_host_agent import metrics_render  # noqa: E402

TEMPLATE = ROOT / "monitoring/prometheus/remote-write.yml.tpl"
SECRETS_DIR = metrics_render.SECRETS_IN_CONTAINER
_KEYS = {"name", "url", "ca_pem", "credentials_file", "profile"}
_PROFILES = {"push": {p: list(v) for p, v in PUSH_PROFILES.items()}, "labels": {n: list(v) for n, v in EXPORT_LABELS.items()}}


class RemoteWriteRenderError(ValueError):
    """A destination the renderer refuses. The message names the field, never the value."""


def _check(dest: dict[str, Any], data_cidrs) -> dict[str, str]:
    keys = set(dest)
    bad = [k for k in keys if any(w in k.lower() for w in ("skip", "insecure", "verify"))]
    if bad:
        raise RemoteWriteRenderError("TLS verification cannot be turned off")
    if keys - _KEYS:
        raise RemoteWriteRenderError(f"unknown keys: {sorted(keys - _KEYS)}")
    name = str(dest.get("name") or "")
    if not valid_name(name):
        raise RemoteWriteRenderError("name: lower-case letters, digits and '-' only")
    url = str(dest.get("url") or "")
    reason = refused_url_reason(url, data_cidrs=data_cidrs)
    if reason:
        raise RemoteWriteRenderError(f"url refused: {reason}")
    profile = str(dest.get("profile") or "operations")
    if profile not in PROFILES:
        raise RemoteWriteRenderError("profile: operations or blocks_incidents")
    pem = str(dest.get("ca_pem") or "")
    try:
        if not pem.strip() or not x509.load_pem_x509_certificates(pem.encode("utf-8")):
            raise RemoteWriteRenderError("ca_pem: a CA certificate is required")
    except ValueError as exc:
        raise RemoteWriteRenderError("ca_pem: not a PEM certificate") from exc
    cred = str(dest.get("credentials_file") or "")
    if ".." in cred.split("/") or posixpath.normpath(cred) != cred or cred != f"{SECRETS_DIR}{name}.token":
        raise RemoteWriteRenderError(f"credentials_file: must be {SECRETS_DIR}<name>.token")
    return {"name": name, "url": url, "profile": profile}


def _entry(d: dict[str, str]) -> dict[str, Any]:
    text = Template(TEMPLATE.read_text(encoding="utf-8")).substitute(
        name=d["name"], url=json.dumps(d["url"]), secrets_dir=SECRETS_DIR
    )
    entry = yaml.safe_load(text)
    entry["write_relabel_configs"] = metrics_render.relabel_rules(d["profile"], _PROFILES)
    return entry


def _rendered(doc: dict[str, Any]) -> str:
    out = yaml.safe_dump(doc, sort_keys=False, width=1_000_000)
    if "insecure_skip_verify" in out.lower() or "BEGIN CERTIFICATE" in out:
        raise RemoteWriteRenderError("refused after rendering")
    return out


def render_remote_write(destinations: list[dict[str, Any]], *, data_cidrs=()) -> str:
    checked = [_check(d, data_cidrs) for d in destinations]
    return _rendered({"remote_write": [_entry(d) for d in checked]})


def render_agent_config(destinations: list[dict[str, Any]], *, data_cidrs=()) -> str:
    checked = [_check(d, data_cidrs) for d in destinations]
    doc = metrics_render.agent_config(checked, _PROFILES)
    doc["remote_write"] = [_entry(d) for d in checked]
    return _rendered(doc)
