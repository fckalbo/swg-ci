"""Render Pomerium config.yaml from template + Mongo ztna_apps (no PyYAML required)."""

from __future__ import annotations

import logging
import os
import re
import tempfile
from pathlib import Path
from typing import Any

from .. import config
from . import store

logger = logging.getLogger(__name__)


def _write_owner_only(path: Path, text: str) -> None:
    """Rendered config carries secrets: owner-only (0600) from the first byte (mkstemp in the same
    dir, fsync, atomic rename), so it never exists with wider bits, not even for an instant."""
    fd, tmp = tempfile.mkstemp(dir=str(path.parent), prefix=f".{path.name}.", suffix=".tmp")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(text)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except FileNotFoundError:
            pass
        raise

# Explicit deny when a catalog app has no grant-derived users (never domain ACL / empty criteria).
DENY_SENTINEL_USER = "__amastan_deny_all@invalid.invalid"


class PomeriumSecretsError(RuntimeError):
    """Raised when required per-box Pomerium secrets are missing (fail closed)."""


def _secrets_dir() -> Path:
    raw = (getattr(config, "POMERIUM_SECRETS_DIR", None) or "").strip()
    if raw:
        return Path(raw)
    # Default: sibling of the OIDC secret file / template tree.
    oidc = (config.POMERIUM_OIDC_CLIENT_SECRET_FILE or "").strip()
    if oidc:
        p = Path(oidc)
        # Prefer …/secrets when the legacy oidc-client-secret path is configured.
        if p.name == "oidc-client-secret":
            return p.parent / "secrets"
        if p.name == "oidc_client_secret":
            return p.parent
    return Path("/config/pomerium/secrets")


def _read_secret_file(path: Path) -> str:
    try:
        return path.read_text(encoding="utf-8").strip()
    except OSError as exc:
        raise PomeriumSecretsError(f"pomerium_secrets_unreadable:{path.name}") from exc


def _load_pomerium_secrets() -> dict[str, str]:
    """Load shared_secret, cookie_secret, oidc_client_secret from the secrets dir.

    Fail closed: missing/empty secrets raise PomeriumSecretsError. Never fall back
    to a constant shared across boxes.
    """
    secrets_dir = _secrets_dir()
    required = {
        "shared_secret": secrets_dir / "shared_secret",
        "cookie_secret": secrets_dir / "cookie_secret",
        "oidc_client_secret": secrets_dir / "oidc_client_secret",
    }
    out: dict[str, str] = {}
    missing: list[str] = []
    for key, path in required.items():
        if not path.is_file():
            # OIDC: also accept legacy compose path + env for transition.
            if key == "oidc_client_secret":
                legacy = (config.POMERIUM_OIDC_CLIENT_SECRET_FILE or "").strip()
                if legacy and Path(legacy).is_file():
                    val = _read_secret_file(Path(legacy))
                    if val:
                        out[key] = val
                        continue
                env_val = (config.POMERIUM_OIDC_CLIENT_SECRET or "").strip()
                if env_val:
                    out[key] = env_val
                    continue
            missing.append(key)
            continue
        val = _read_secret_file(path)
        if not val or len(val) < 24:
            missing.append(key)
            continue
        out[key] = val
    if missing:
        raise PomeriumSecretsError(
            "pomerium_secrets_missing:" + ",".join(missing)
        )
    return out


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
        # Empty catalog: Host route with explicit deny (never domain-open demo).
        lines.append(f"  - from: {_yaml_str(f'https://{data_ip}:8445')}")
        lines.append('    to: "http://ztna-demo-app:80"')
        lines.append("    pass_identity_headers: true")
        lines.append("    allowed_users:")
        lines.append(f"      - {_yaml_str(DENY_SENTINEL_USER)}")
        return "\n".join(lines) + "\n"
    for doc in enabled:
        from_url = (doc.get("from_url") or "").strip()
        to_url = (doc.get("to_url") or "").strip()
        if not from_url or not to_url:
            continue
        base_from, prefix = _split_from_url(from_url)
        if not base_from:
            continue
        # A2: never emit allowed_domains for catalog apps.
        users = [u for u in (doc.get("allowed_users") or []) if u]
        emails = [u for u in users if "@" in u]
        sams = [u for u in users if "@" not in u]
        lines.append(f"  - from: {_yaml_str(base_from)}")
        lines.append(f"    to: {_yaml_str(to_url)}")
        if prefix:
            lines.append(f"    prefix: {_yaml_str(prefix)}")
        lines.append("    pass_identity_headers: true")
        if emails:
            lines.append("    allowed_users:")
            for u in emails:
                lines.append(f"      - {_yaml_str(u)}")
        if sams:
            lines.append("    allowed_idp_claims:")
            lines.append("      preferred_username:")
            for u in sams:
                lines.append(f"        - {_yaml_str(u)}")
        if not emails and not sams:
            lines.append("    allowed_users:")
            lines.append(f"      - {_yaml_str(DENY_SENTINEL_USER)}")
    if len(lines) == 1:
        # No valid from/to among enabled apps — same deny Host route.
        lines.append(f"  - from: {_yaml_str(f'https://{data_ip}:8445')}")
        lines.append('    to: "http://ztna-demo-app:80"')
        lines.append("    pass_identity_headers: true")
        lines.append("    allowed_users:")
        lines.append(f"      - {_yaml_str(DENY_SENTINEL_USER)}")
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


def _apply_secret_fields(base: str, secrets: dict[str, str]) -> str:
    """Substitute secret fields; refuse leftover placeholders."""
    mapping = {
        "shared_secret": secrets["shared_secret"],
        "cookie_secret": secrets["cookie_secret"],
        "idp_client_secret": secrets["oidc_client_secret"],
    }
    text = base
    for key, value in mapping.items():
        text = re.sub(
            rf"(?m)^{key}:\s*.*$",
            f"{key}: {_yaml_str(value)}",
            text,
        )
        if not re.search(rf"(?m)^{key}:\s*", text):
            raise PomeriumSecretsError(f"pomerium_secrets_template_missing_field:{key}")
    if "${POMERIUM_" in text or "REPLACE_VIA_SECRETS" in text:
        raise PomeriumSecretsError("pomerium_secrets_placeholder_unresolved")
    return text


async def render_pomerium_config(*, tenant_id: str = "global") -> str | None:
    """Write Pomerium YAML to POMERIUM_CONFIG_PATH. Returns path or None if skipped.

    Raises PomeriumSecretsError when per-box secrets are missing (fail closed).
    """
    out_path = (config.POMERIUM_CONFIG_PATH or "").strip()
    if not out_path:
        return None
    data_ip = (config.SWG_DATA_IP or "").strip()
    mgmt_ip = (config.SWG_MGMT_IP or "").strip()
    if not data_ip or not mgmt_ip:
        return None
    secrets = _load_pomerium_secrets()
    # Public issuer must match Keycloak KC_HOSTNAME (browser OIDC); not keycloak:8080.
    idp_url = (
        (getattr(config, "POMERIUM_IDP_PROVIDER_URL", None) or "").strip()
        or f"http://{mgmt_ip}:8090/realms/ai-swg"
    )
    # Authenticate hostname must differ from app Host (port-only split fails session).
    auth_url = (
        config.POMERIUM_AUTHENTICATE_URL or "https://ztna-auth.lab:8445"
    ).strip()
    tmpl_path = (config.POMERIUM_CONFIG_TEMPLATE or "").strip()
    if tmpl_path and Path(tmpl_path).is_file():
        base = Path(tmpl_path).read_text(encoding="utf-8")
        base = _strip_routes_block(base)
        base = _apply_secret_fields(base, secrets)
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
shared_secret: {_yaml_str(secrets["shared_secret"])}
cookie_secret: {_yaml_str(secrets["cookie_secret"])}
idp_provider: oidc
idp_provider_url: {_yaml_str(idp_url)}
idp_client_id: pomerium
idp_client_secret: {_yaml_str(secrets["oidc_client_secret"])}
cookie_name: "_amastan_ztna"
cookie_expire: 1h

"""
    apps = await store.list_apps(tenant_id=tenant_id, limit=200)
    text = base + _routes_yaml(apps, data_ip=data_ip)
    path = Path(out_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    # Secrets are embedded in the rendered YAML — owner-only (0600) from the first byte, never 0644.
    _write_owner_only(path, text)
    logger.info("pomerium config rendered → %s", out_path)
    return out_path
