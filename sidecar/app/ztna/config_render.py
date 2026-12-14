"""Render Pomerium config.yaml from template + Mongo ztna_apps (no PyYAML required)."""

from __future__ import annotations

import logging
import os
import re
from pathlib import Path
from typing import Any

from .. import config
from . import store

logger = logging.getLogger(__name__)


def _read_secret() -> str:
    path = (config.POMERIUM_OIDC_CLIENT_SECRET_FILE or "").strip()
    if path:
        try:
            return Path(path).read_text(encoding="utf-8").strip()
        except OSError:
            pass
    return (config.POMERIUM_OIDC_CLIENT_SECRET or "").strip() or "lab-pomerium-change-me"


def _yaml_str(s: str) -> str:
    return '"' + s.replace("\\", "\\\\").replace('"', '\\"') + '"'


def _split_from_url(from_url: str) -> tuple[str, str | None]:
    """Pomerium rejects paths in ``from`` — move path to ``prefix`` (v0.28+)."""
    from urllib.parse import urlsplit, urlunsplit

    parts = urlsplit((from_url or "").strip())
    path = (parts.path or "").rstrip("/")
    if not path or path == "/":
        base = urlunsplit((parts.scheme, parts.netloc, "", "", ""))
        return base, None
    base = urlunsplit((parts.scheme, parts.netloc, "", "", ""))
    return base, path


def _routes_yaml(apps: list[dict[str, Any]], *, data_ip: str) -> str:
    lines: list[str] = ["routes:"]
    enabled = [d for d in apps if d.get("enabled", True)]
    if not enabled:
        enabled = [
            {
                "from_url": f"https://{data_ip}:8445",
                "to_url": "http://ztna-demo-app:80",
                "allowed_domains": ["ai-swg.local"],
            }
        ]
    for doc in enabled:
        from_url = (doc.get("from_url") or "").strip()
        to_url = (doc.get("to_url") or "").strip()
        if not from_url or not to_url:
            continue
        base_from, prefix = _split_from_url(from_url)
        if not base_from:
            continue
        domains = [d for d in (doc.get("allowed_domains") or []) if d]
        users = [u for u in (doc.get("allowed_users") or []) if u]
        # Emails → allowed_users; bare sAM → preferred_username claim (LDAP-fed
        # Keycloak often has no email claim until AD mail is populated).
        emails = [u for u in users if "@" in u]
        sams = [u for u in users if "@" not in u]
        if not domains and not emails and not sams:
            domains = ["ai-swg.local"]
        lines.append(f"  - from: {_yaml_str(base_from)}")
        lines.append(f"    to: {_yaml_str(to_url)}")
        if prefix:
            lines.append(f"    prefix: {_yaml_str(prefix)}")
        lines.append("    pass_identity_headers: true")
        if domains:
            lines.append("    allowed_domains:")
            for d in domains:
                lines.append(f"      - {_yaml_str(d)}")
        if emails:
            lines.append("    allowed_users:")
            for u in emails:
                lines.append(f"      - {_yaml_str(u)}")
        if sams:
            lines.append("    allowed_idp_claims:")
            lines.append("      preferred_username:")
            for u in sams:
                lines.append(f"        - {_yaml_str(u)}")
    if len(lines) == 1:
        lines.append(f"  - from: {_yaml_str(f'https://{data_ip}:8445')}")
        lines.append('    to: "http://ztna-demo-app:80"')
        lines.append("    pass_identity_headers: true")
        lines.append("    allowed_domains:")
        lines.append('      - "ai-swg.local"')
    return "\n".join(lines) + "\n"


def _strip_routes_block(text: str) -> str:
    """Remove existing top-level routes: block from a Pomerium YAML template."""
    lines = text.splitlines(keepends=True)
    out: list[str] = []
    i = 0
    while i < len(lines):
        if re.match(r"^routes:\s*$", lines[i]):
            i += 1
            while i < len(lines) and (lines[i].startswith(" ") or lines[i].startswith("\t") or lines[i].strip() == ""):
                # Stop if next top-level key appears after blank (handled by indent check)
                if lines[i].strip() and not (lines[i].startswith(" ") or lines[i].startswith("\t")):
                    break
                i += 1
            continue
        out.append(lines[i])
        i += 1
    return "".join(out).rstrip() + "\n\n"


async def render_pomerium_config(*, tenant_id: str = "global") -> str | None:
    """Write Pomerium YAML to POMERIUM_CONFIG_PATH. Returns path or None if skipped."""
    out_path = (config.POMERIUM_CONFIG_PATH or "").strip()
    if not out_path:
        return None
    data_ip = (config.SWG_DATA_IP or "").strip()
    mgmt_ip = (config.SWG_MGMT_IP or "").strip()
    if not data_ip or not mgmt_ip:
        return None
    # Public issuer must match Keycloak KC_HOSTNAME (browser OIDC); not keycloak:8080.
    idp_url = (
        (getattr(config, "POMERIUM_IDP_PROVIDER_URL", None) or "").strip()
        or f"http://{mgmt_ip}:8090/realms/ai-swg"
    )
    # Authenticate hostname must differ from app Host (port-only split fails session).
    auth_url = (
        config.POMERIUM_AUTHENTICATE_URL or "https://ztna-auth.lab:8445"
    ).strip()
    secret = _read_secret()
    tmpl_path = (config.POMERIUM_CONFIG_TEMPLATE or "").strip()
    if tmpl_path and Path(tmpl_path).is_file():
        base = Path(tmpl_path).read_text(encoding="utf-8")
        base = _strip_routes_block(base)
        base = re.sub(
            r'(?m)^idp_client_secret:\s*.*$',
            f"idp_client_secret: {_yaml_str(secret)}",
            base,
        )
        base = re.sub(
            r'(?m)^authenticate_service_url:\s*.*$',
            f"authenticate_service_url: {_yaml_str(auth_url)}",
            base,
        )
        base = re.sub(
            r'(?m)^idp_provider_url:\s*.*$',
            f"idp_provider_url: {_yaml_str(idp_url)}",
            base,
        )
    else:
        base = f"""address: ":443"
certificate_file: "/pomerium/tls/tls.crt"
certificate_key_file: "/pomerium/tls/tls.key"
authenticate_service_url: {_yaml_str(auth_url)}
shared_secret: "CHANGE_ME_POMERIUM_SHARED_SECRET_B64"
cookie_secret: "CHANGE_ME_POMERIUM_COOKIE_SECRET_B64"
idp_provider: oidc
idp_provider_url: {_yaml_str(idp_url)}
idp_client_id: pomerium
idp_client_secret: {_yaml_str(secret)}
cookie_name: "_amastan_ztna"
cookie_expire: 1h

"""
    apps = await store.list_apps(tenant_id=tenant_id, limit=200)
    text = base + _routes_yaml(apps, data_ip=data_ip)
    path = Path(out_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(text, encoding="utf-8")
    os.replace(tmp, path)
    logger.info("pomerium config rendered → %s", out_path)
    return out_path
