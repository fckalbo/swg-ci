"""The one list of AI apps (config/ai-guard/catalogue.yaml) and its loader.

Deliberately does not import ``app.config``: config derives CASB_AI_SAFE_HOSTS from this
catalogue, so importing config here would be circular. The path comes from the environment.
"""

from __future__ import annotations

import logging
import os
import re
from dataclasses import dataclass
from datetime import date, datetime
from functools import lru_cache
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any

import yaml

logger = logging.getLogger(__name__)

MODES = ("allow", "account_only", "check", "remote_browser", "block")
CLASSES = ("chat", "api", "coding", "mcp")
FAIL_MODES = ("open", "closed")

_HOST_RE = re.compile(
    r"(\*\.)?[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+"
)
_REQUIRED = ("id", "name", "class", "hosts", "mode", "fail_mode")


@dataclass(frozen=True)
class AiApp:
    id: str
    name: str
    app_class: str
    hosts: tuple[str, ...]
    mode: str
    fail_mode: str
    note: str = ""
    risk: dict[str, str] | None = None


@dataclass(frozen=True)
class Catalogue:
    version: int
    apps: tuple[AiApp, ...]


class CatalogueError(ValueError):
    """The catalogue file is not valid."""


def _candidate_paths() -> list[Path]:
    out: list[Path] = []
    env = (os.environ.get("AI_GUARD_CATALOGUE_PATH") or "").strip()
    if env:
        out.append(Path(env))
    out.append(Path("/config/ai-guard/catalogue.yaml"))
    out.append(Path(__file__).resolve().parents[3] / "config/ai-guard/catalogue.yaml")
    return out


def _default_path() -> Path:
    paths = _candidate_paths()
    if (os.environ.get("AI_GUARD_CATALOGUE_PATH") or "").strip():
        return paths[0]
    for p in paths:
        if p.is_file():
            return p
    return paths[-1]


def _check_host(app_id: str, host: Any) -> str:
    if not isinstance(host, str) or not _HOST_RE.fullmatch(host):
        raise CatalogueError(f"app {app_id!r}: bad host {host!r}")
    if host.startswith("*.") and host[2:].count(".") < 1:
        raise CatalogueError(f"app {app_id!r}: wildcard host {host!r} needs two labels after '*.'")
    return host


RISK_TEXT_KEYS = ("trains_on_data", "data_location", "company_plan", "tenant_header")
RISK_KEYS = RISK_TEXT_KEYS + ("as_of", "source")
_DAY_RE = re.compile(r"\d{4}-\d{2}-\d{2}")


def _parse_risk(app_id: str, raw: Any) -> dict[str, str] | None:
    """The optional risk block: all six keys or none; any other shape is a CatalogueError."""
    if raw is None:
        return None
    if not isinstance(raw, dict) or set(raw) != set(RISK_KEYS):
        raise CatalogueError(f"app {app_id!r}: risk needs exactly {', '.join(RISK_KEYS)}")
    out: dict[str, str] = {}
    for key in RISK_KEYS:
        v = raw[key]
        if isinstance(v, (date, datetime)) and key == "as_of":
            v = v.isoformat()[:10]  # YAML reads an unquoted date as a date
        if not isinstance(v, str) or not v.strip() or len(v) > 200:
            raise CatalogueError(f"app {app_id!r}: risk.{key} must be a string of 1..200 characters")
        out[key] = v
    try:
        if not _DAY_RE.fullmatch(out["as_of"]):
            raise ValueError
        datetime.strptime(out["as_of"], "%Y-%m-%d")
    except ValueError:
        raise CatalogueError(f"app {app_id!r}: risk.as_of must be YYYY-MM-DD") from None
    if not out["source"].startswith("https://") or any(c.isspace() for c in out["source"]):
        raise CatalogueError(f"app {app_id!r}: risk.source must be an https URL")
    return out


def _parse_app(raw: Any, index: int) -> AiApp:
    if not isinstance(raw, dict):
        raise CatalogueError(f"app #{index}: not a mapping")
    app_id = str(raw.get("id", f"#{index}"))
    for key in _REQUIRED:
        if raw.get(key) in (None, "", []):
            raise CatalogueError(f"app {app_id!r}: missing field {key!r}")
    for key in ("id", "name", "class", "mode", "fail_mode"):
        if not isinstance(raw[key], str):
            raise CatalogueError(f"app {app_id!r}: field {key!r} must be a string")
    if raw["class"] not in CLASSES:
        raise CatalogueError(f"app {app_id!r}: unknown class {raw['class']!r}")
    if raw["mode"] not in MODES:
        raise CatalogueError(f"app {app_id!r}: unknown mode {raw['mode']!r}")
    if raw["fail_mode"] not in FAIL_MODES:
        raise CatalogueError(f"app {app_id!r}: unknown fail_mode {raw['fail_mode']!r}")
    if not isinstance(raw["hosts"], list):
        raise CatalogueError(f"app {app_id!r}: hosts must be a list")
    hosts = tuple(_check_host(app_id, h) for h in raw["hosts"])
    return AiApp(
        id=raw["id"],
        name=raw["name"],
        app_class=raw["class"],
        hosts=hosts,
        mode=raw["mode"],
        fail_mode=raw["fail_mode"],
        note=str(raw.get("note") or ""),
        risk=_parse_risk(app_id, raw["risk"]) if "risk" in raw else None,
    )


def load_catalogue(path: Path | None = None) -> Catalogue:
    p = Path(path) if path is not None else _default_path()
    try:
        data = yaml.safe_load(p.read_text(encoding="utf-8"))
    except OSError as exc:
        raise CatalogueError(f"cannot read catalogue {str(p)!r}: {exc.strerror}") from exc
    except yaml.YAMLError as exc:
        raise CatalogueError(f"catalogue {str(p)!r} is not valid YAML") from exc
    if not isinstance(data, dict):
        raise CatalogueError("catalogue must be a mapping")
    version = data.get("version")
    if isinstance(version, bool) or not isinstance(version, int):
        raise CatalogueError(f"version must be an integer, got {version!r}")
    raw_apps = data.get("apps")
    if not isinstance(raw_apps, list):
        raise CatalogueError("apps must be a list")
    apps: list[AiApp] = []
    seen: set[str] = set()
    for i, raw in enumerate(raw_apps):
        app = _parse_app(raw, i)
        if app.id in seen:
            raise CatalogueError(f"duplicate app id {app.id!r}")
        seen.add(app.id)
        apps.append(app)
    return Catalogue(version=version, apps=tuple(apps))


def app_for_host(cat: Catalogue, host: str) -> AiApp | None:
    h = (host or "").strip().lower()
    if ":" in h:
        h = h.rsplit(":", 1)[0]
    if h.endswith("."):
        h = h[:-1]
    if not h:
        return None
    for app in cat.apps:
        for pattern in app.hosts:
            if pattern == h:
                return app
            if pattern.startswith("*.") and h.endswith(pattern[1:]):
                return app
    return None


def guard_plugin_payload(cat: Catalogue, *, enabled: bool, apps_policy: Sequence[Mapping] | None = None) -> dict:
    """Wasm ``ai_guard`` payload. With ``apps_policy`` (the v2 ``apps``) it lists mode check or block with the
    policy's fail_mode; without it, the catalogue's own defaults (static render, no MongoDB needed)."""
    if not enabled:
        apps: list[dict] = []
    elif apps_policy is None:
        apps = [
            {"id": a.id, "hosts": list(a.hosts), "fail_mode": a.fail_mode}
            for a in cat.apps
            if a.mode == "check"
        ]
    else:
        apps = [
            {"id": a["id"], "hosts": list(a["hosts"]), "fail_mode": a.get("fail_mode") or "closed"}
            for a in apps_policy
            if a.get("mode") in ("check", "block")
        ]
    return {"enabled": bool(enabled), "workers": 2, "apps": apps}


@lru_cache(maxsize=1)
def literal_hosts_or_empty() -> tuple[str, ...]:
    """Non-wildcard catalogue hosts for the legacy lists; () and one warning if unloadable."""
    try:
        cat = load_catalogue()
    except Exception as exc:  # never break sidecar import over the catalogue
        logger.warning("AI catalogue not loaded, legacy AI host lists keep literals only: %s", exc)
        return ()
    return tuple(h for a in cat.apps for h in a.hosts if not h.startswith("*."))
