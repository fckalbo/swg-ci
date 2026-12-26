"""Admin Certificate Management API — proxies cert-rotator + local CA files."""

from __future__ import annotations

import ipaddress
import logging
import os
import re
from pathlib import Path
from typing import Any

import httpx
from fastapi import APIRouter, Depends, HTTPException, Request, Response
from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from .admin_audit_chain import guarded_admin_change
from .auth import Identity
from .cert_bands import auto_renew_warn_below_days, enrich_cert_component
from .rbac import require_role

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/admin/certificates", tags=["certificates"])

# Match certmgmt.params DNS rules (sidecar fails closed before rotator).
_DNS_RE = re.compile(
    r"^(?=.{1,253}$)(?!-)[A-Za-z0-9-]{1,63}(?<!-)(\.(?!-)[A-Za-z0-9-]{1,63}(?<!-))*$"
)
# Historic LEAF_WARN_DAYS=21 — replaced by auto-renew overdue floor (cert_bands).
_LEAF_WARN_DAYS = auto_renew_warn_below_days()
_LEAF_LIFETIME_DAYS = 30.0
_ADMIN_UI_LIFETIME_DAYS = 397.0
_CA_LIFETIME_DAYS_DEFAULT = 3650.0  # 10y typical appliance CA


def _leaf_warn_days() -> float:
    """Warn threshold for auto-renewed inspection leaf: overdue renewal floor."""
    # Honour LEAF_WARN_DAYS only when explicitly set (lab override); else cert_bands.
    raw = (os.getenv("LEAF_WARN_DAYS") or os.getenv("_LEAF_WARN_DAYS") or "").strip()
    if raw:
        try:
            value = float(raw)
            if value > 0:
                return value
        except ValueError:
            pass
    return auto_renew_warn_below_days()


def _leaf_valid_days() -> int:
    raw = (os.getenv("LEAF_VALID_DAYS") or "").strip()
    if raw:
        try:
            value = int(raw)
            if value >= 1:
                return value
        except ValueError:
            pass
    return 30


def _certs_dir() -> Path:
    env = (os.getenv("SWG_CERTS_DIR") or os.getenv("CERTS_DIR") or "").strip()
    if env:
        return Path(env)
    # Common mounts / repo-relative
    for candidate in (
        Path("/certs"),
        Path(__file__).resolve().parents[2] / "certs",
        Path("/home/swg/swg-project/certs"),
    ):
        if candidate.is_dir():
            return candidate
    return Path("/certs")


def _ca_path() -> Path:
    return _certs_dir() / "ca.crt"


def _interception_ca_path() -> Path:
    """TLS bump / MITM CA (Wave 2 Q9 split). Absent on legacy single-CA boxes."""
    return _certs_dir() / "tls-bump" / "ca.crt"


def _leaf_path() -> Path:
    return _certs_dir() / "server.crt"


def _rotator_base() -> str:
    return (os.getenv("SWG_CERT_ROTATOR_URL") or "http://127.0.0.1:9099").rstrip("/")


def first_pem_cert_block(text: str) -> str:
    """Return first CERTIFICATE PEM block (same algorithm as certmgmt.ca_store.ca_pem_only)."""
    begin = "-----BEGIN CERTIFICATE-----"
    end = "-----END CERTIFICATE-----"
    i = text.find(begin)
    j = text.find(end, i)
    if i < 0 or j < 0:
        return ""
    return text[i : j + len(end)].strip() + "\n"


def fingerprint_sha256_pem(pem: str) -> str:
    """DER SHA-256 colon-hex — must match certmgmt.ca_store.fingerprint_sha256."""
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes

    cert = x509.load_pem_x509_certificate(pem.encode("utf-8"))
    digest = cert.fingerprint(hashes.SHA256())
    return ":".join(f"{b:02X}" for b in digest)


def load_trust_material() -> dict[str, str]:
    """Return trust material for desired-state.

    ``ca_cert_pem`` is the appliance/control-plane CA (``:8443`` pin). When CAs are
    split (W4-CA / Q9), ``interception_ca_pem`` is the TLS-bump CA for the OS/browser
    trust store. Legacy single-CA boxes omit ``interception_ca_pem``.
    """
    path = _ca_path()
    if not path.is_file():
        return {"ca_fingerprint": "", "ca_cert_pem": ""}
    raw = path.read_text(encoding="utf-8")
    pem = first_pem_cert_block(raw)
    if not pem:
        return {"ca_fingerprint": "", "ca_cert_pem": ""}
    out: dict[str, str] = {"ca_cert_pem": pem, "ca_fingerprint": ""}
    try:
        out["ca_fingerprint"] = fingerprint_sha256_pem(pem)
    except Exception:
        # Fail closed — never invent a non-DER fingerprint format.
        logger.warning("CA PEM present but fingerprint parse failed at %s", path)

    inter_path = _interception_ca_path()
    if inter_path.is_file():
        inter_pem = first_pem_cert_block(inter_path.read_text(encoding="utf-8"))
        if inter_pem and inter_pem.strip() != pem.strip():
            # Distinct interception CA (not a leftover copy of the appliance CA).
            out["interception_ca_pem"] = inter_pem
    return out


def _local_status() -> dict[str, Any]:
    trust = load_trust_material()
    out: dict[str, Any] = {
        "source": "local_files",
        "ca": {"present": bool(trust["ca_cert_pem"]), "fingerprint_sha256": trust["ca_fingerprint"]},
        "leaf": {"present": _leaf_path().is_file()},
        "warnings": [],
        "rotator_reachable": False,
        "warn_days": _leaf_warn_days(),
        "leaf_valid_days": _leaf_valid_days(),
        "health": "approaching_expiry",
    }
    try:
        from cryptography import x509
        from cryptography.hazmat.primitives import hashes
        import datetime as dt

        if _ca_path().is_file():
            ca = x509.load_pem_x509_certificate(_ca_path().read_bytes())
            na = getattr(ca, "not_valid_after_utc", None) or ca.not_valid_after.replace(tzinfo=dt.timezone.utc)
            nb = getattr(ca, "not_valid_before_utc", None) or ca.not_valid_before.replace(tzinfo=dt.timezone.utc)
            days = (na - dt.datetime.now(dt.timezone.utc)).total_seconds() / 86400.0
            life = max((na - nb).total_seconds() / 86400.0, 1.0)
            out["ca"]["days_left"] = round(days, 3)
            out["ca"]["not_after"] = na.isoformat()
            out["ca"] = enrich_cert_component(
                out["ca"], lifetime_days=life, auto_renewed=False
            )
            band = out["ca"].get("expiry_band")
            out["ca"]["health"] = "healthy" if band == "ok" else "approaching_expiry"
            if band in {"warn", "critical"}:
                out["warnings"].append("ca_expiring")
        else:
            out["ca"]["health"] = "missing"
            out["ca"] = enrich_cert_component(
                out["ca"], lifetime_days=_CA_LIFETIME_DAYS_DEFAULT, auto_renewed=False
            )
        if _leaf_path().is_file():
            leaf = x509.load_pem_x509_certificate(_leaf_path().read_bytes())
            na = getattr(leaf, "not_valid_after_utc", None) or leaf.not_valid_after.replace(tzinfo=dt.timezone.utc)
            days = (na - dt.datetime.now(dt.timezone.utc)).total_seconds() / 86400.0
            out["leaf"]["days_left"] = round(days, 3)
            out["leaf"]["not_after"] = na.isoformat()
            out["leaf"]["fingerprint_sha256"] = ":".join(
                f"{b:02X}" for b in leaf.fingerprint(hashes.SHA256())
            )
            out["leaf"] = enrich_cert_component(
                out["leaf"],
                lifetime_days=float(out["leaf_valid_days"] or _LEAF_LIFETIME_DAYS),
                auto_renewed=True,
            )
            band = out["leaf"].get("expiry_band")
            out["leaf"]["health"] = "healthy" if band == "ok" else "approaching_expiry"
            if band in {"warn", "critical"}:
                out["warnings"].append("leaf_expiring")
        else:
            out["leaf"]["health"] = "missing"
            out["leaf"] = enrich_cert_component(
                out["leaf"], lifetime_days=_LEAF_LIFETIME_DAYS, auto_renewed=True
            )
    except Exception:
        logger.debug("local cert parse failed", exc_info=True)
    out["health"] = "healthy" if not out["warnings"] else "approaching_expiry"
    return out


# cert-rotator refuses these reads without the token (event history, Admin UI cert state).
# The public CA (/v1/certs/ca.pem) stays open and is fetched without it.
_ROTATOR_TOKEN_GATED_GETS = frozenset(
    {"/v1/certs/status", "/v1/certs/ca/staged.pem", "/v1/certs/ca/staged-interception.pem"}
)


def _rotator_headers() -> dict[str, str]:
    """cert-rotator refuses every POST without CERT_ROTATOR_API_TOKEN (shared via .env)."""
    token = (os.getenv("CERT_ROTATOR_API_TOKEN") or "").strip()
    return {"X-Amastan-Cert-Token": token} if token else {}


async def _rotator_get(path: str) -> tuple[int, Any]:
    url = f"{_rotator_base()}{path}"
    headers = _rotator_headers() if path in _ROTATOR_TOKEN_GATED_GETS else {}
    try:
        async with httpx.AsyncClient(timeout=5.0) as client:
            r = await client.get(url, headers=headers)
            if r.headers.get("content-type", "").startswith("application/json"):
                return r.status_code, r.json()
            return r.status_code, r.text
    except Exception as e:
        return 0, {"error": str(e)}


async def _rotator_post(path: str, payload: dict[str, Any] | None = None) -> tuple[int, Any]:
    url = f"{_rotator_base()}{path}"
    try:
        async with httpx.AsyncClient(timeout=120.0) as client:
            r = await client.post(
                url, json=payload if payload is not None else {}, headers=_rotator_headers()
            )
            try:
                return r.status_code, r.json()
            except Exception:
                return r.status_code, {"raw": r.text}
    except Exception as e:
        return 0, {"error": str(e)}


async def staged_ca_for_agents() -> str | None:
    """The control-plane CA staged for a rotation (pending confirm), or None.

    W2-PF11: desired state hands it to agents as a box-signed "next CA" order, and the console
    counts who has it. Round 2: asked on every build, never cached: after an abort the order must
    be gone on the next build in every worker, and after a confirm only the live CA is published.
    No answer from the certificate manager means no order (never a remembered one)."""
    code, body = await _rotator_get("/v1/certs/ca/staged.pem")
    if code == 200 and isinstance(body, str) and "BEGIN CERTIFICATE" in body:
        return first_pem_cert_block(body) or None
    if code != 404:
        logger.warning("staged CA not read from the certificate manager (HTTP %s): no next-CA order", code)
    return None


async def staged_interception_ca_for_agents() -> str | None:
    """The interception (TLS bump) CA staged alongside the control-plane next CA, or None.

    Same PF11 staging channel (published on ``trust.next_ca.interception_ca_pem``), not a
    second rotation API. Absent on legacy single-CA boxes and when nothing is staged.
    """
    code, body = await _rotator_get("/v1/certs/ca/staged-interception.pem")
    if code == 200 and isinstance(body, str) and "BEGIN CERTIFICATE" in body:
        return first_pem_cert_block(body) or None
    if code not in (404, 0):
        logger.warning(
            "staged interception CA not read from the certificate manager (HTTP %s)", code
        )
    return None


async def envoy_files_report() -> dict[str, Any] | None:
    """What the certificate manager reports about certs/envoy (file names only), or None when it
    did not say: no answer, a refused read, or a manager that predates the report.

    The sidecar has no mount of that folder on an appliance (its /certs is the public copy), so
    this report is the only thing it can judge the folder by.
    """
    code, remote = await _rotator_get("/v1/certs/status")
    if code != 200 or not isinstance(remote, dict):
        return None
    report = remote.get("envoy_files")
    return report if isinstance(report, dict) else None


class ConfirmBody(BaseModel):
    confirm: bool = False


class CaStageBody(BaseModel):
    common_name: str = Field(..., min_length=1, max_length=64)
    organization: str | None = Field(default=None, max_length=64)
    organizational_unit: str | None = Field(default=None, max_length=64)
    country: str | None = Field(default=None, max_length=2)
    validity_years: int = Field(default=10, ge=1, le=30)
    key_size: int = Field(default=2048)

    @field_validator("common_name")
    @classmethod
    def _cn_required(cls, v: str) -> str:
        text = (v or "").strip()
        if not text:
            raise ValueError("common_name is required")
        return text

    @field_validator("organization", "organizational_unit", mode="before")
    @classmethod
    def _blank_to_none(cls, v: Any) -> Any:
        if v is None:
            return None
        if isinstance(v, str) and not v.strip():
            return None
        return v.strip() if isinstance(v, str) else v

    @field_validator("country")
    @classmethod
    def _country(cls, v: str | None) -> str | None:
        if v is None or (isinstance(v, str) and not v.strip()):
            return None
        cc = str(v).strip().upper()
        if len(cc) != 2 or not cc.isalpha():
            raise ValueError("country must be a 2-letter code")
        return cc

    @field_validator("key_size")
    @classmethod
    def _key_size(cls, v: int) -> int:
        if v not in (2048, 4096):
            raise ValueError("key_size must be 2048 or 4096")
        return v


class LeafRotateBody(BaseModel):
    # W10 A33 (B-123): an unknown field (the console once sent ``sans``) is a 422, never dropped.
    model_config = ConfigDict(extra="forbid")

    common_name: str | None = Field(default=None, max_length=64)
    dns_sans: list[str] | None = None
    ip_sans: list[str] | None = None
    validity_days: int | None = Field(default=None, ge=1, le=825)

    @field_validator("common_name", mode="before")
    @classmethod
    def _cn(cls, v: Any) -> Any:
        if v is None:
            return None
        if isinstance(v, str):
            text = v.strip()
            return text or None
        return v

    @field_validator("dns_sans", "ip_sans", mode="before")
    @classmethod
    def _lists(cls, v: Any) -> Any:
        if v is None or v == "":
            return None
        if isinstance(v, str):
            parts = [p.strip() for p in v.replace(";", ",").split(",") if p.strip()]
            return parts or None
        return v

    @model_validator(mode="after")
    def _normalize(self) -> LeafRotateBody:
        if self.dns_sans is not None:
            cleaned: list[str] = []
            for s in self.dns_sans:
                if not s or not str(s).strip():
                    continue
                name = str(s).strip().lower().rstrip(".")
                if " " in name or "/" in name or not _DNS_RE.match(name):
                    raise ValueError(f"invalid dns_sans entry: {s!r}")
                cleaned.append(name)
            self.dns_sans = cleaned or None
        if self.ip_sans is not None:
            cleaned_ips: list[str] = []
            for s in self.ip_sans:
                if not s or not str(s).strip():
                    continue
                raw = str(s).strip()
                try:
                    cleaned_ips.append(str(ipaddress.ip_address(raw)))
                except ValueError as e:
                    raise ValueError(f"invalid ip_sans entry: {raw!r}") from e
            self.ip_sans = cleaned_ips or None
        return self

    def to_payload(self) -> dict[str, Any]:
        data = self.model_dump(exclude_none=True)
        return data


# Publish at most once per staged_at when the 24h CA confirm SLA is exceeded.
_CA_TIMEOUT_PUBLISHED_AT: str | None = None
_CERT_CATALOG_EVENT = "cert.leaf_expiring"


def _pending_timeout_payload(status: dict[str, Any]) -> dict[str, Any] | None:
    rotation = status.get("ca_rotation") or {}
    if not isinstance(rotation, dict) or rotation.get("status") != "pending_confirm":
        return None
    timeout = status.get("timeout_no_admin_action")
    if not isinstance(timeout, dict):
        timeout = rotation.get("timeout_no_admin_action")
    return timeout if isinstance(timeout, dict) else None


async def maybe_publish_ca_stage_timeout(status: dict[str, Any]) -> None:
    """Emit via NotificationService.publish using an existing cert catalog event.

    Does not add a catalog id or a notification microservice. Guided CA stays
    pending (never silent-activate) even after the 24h SLA is exceeded.
    """
    global _CA_TIMEOUT_PUBLISHED_AT
    timeout = _pending_timeout_payload(status)
    if not timeout or not timeout.get("exceeded"):
        return
    staged_at = str(timeout.get("staged_at") or "")
    if staged_at and staged_at == _CA_TIMEOUT_PUBLISHED_AT:
        return
    try:
        from .notifications.catalog import EVENT_CATALOG
        from .notifications.service import get_notification_service
    except Exception:
        logger.debug("notification control plane unavailable", exc_info=True)
        return
    if _CERT_CATALOG_EVENT not in EVENT_CATALOG:
        return
    elapsed = timeout.get("elapsed_hours")
    sla = timeout.get("sla_hours")
    try:
        await get_notification_service().publish(
            _CERT_CATALOG_EVENT,
            days_to_expiry=(status.get("leaf") or {}).get("days_left", "?"),
            summary=(
                "Guided CA stage pending exceeded 24h SLA "
                f"(timeout_no_admin_action elapsed {elapsed}h / {sla}h)"
            ),
            timeout_no_admin_action=True,
            elapsed_hours=elapsed,
            sla_hours=sla,
            ca_status=(status.get("ca_rotation") or {}).get("status"),
        )
        _CA_TIMEOUT_PUBLISHED_AT = staged_at or _CA_TIMEOUT_PUBLISHED_AT
    except Exception:
        logger.debug("CA stage timeout notify failed", exc_info=True)


_MANAGER_EXPIRY_WARNINGS = frozenset({"leaf_expiring", "ca_expiring", "admin_ui_expiring"})


def admin_ui_is_auto_renewed(source: str | None) -> bool:
    """Only an explicit rotator-issued source is auto-renewed; unknown/missing is not."""
    return str(source or "").strip().lower() == "ca-issued"


# Manager expiry verdicts (LEAF_WARN_DAYS=21 path) are replaced by cert_bands.
_MANAGER_EXPIRY_HEALTH = frozenset({"healthy", "approaching_expiry"})
# Non-expiry verdicts are kept; the band must never upgrade or replace them.
_MANAGER_NON_EXPIRY_HEALTH = frozenset({"unhealthy", "missing"})
_TRUSTED_COMPONENT_HEALTH = _MANAGER_EXPIRY_HEALTH | _MANAGER_NON_EXPIRY_HEALTH


def merge_component_health_with_expiry_band(
    manager_health: Any, band: Any
) -> str:
    """Combine cert-manager health with an expiry band.

    Split (W2-PF19 round 2):
    - Expiry verdicts (``healthy``, ``approaching_expiry``): the sidecar band
      decides (``ok`` → ``healthy``, ``warn``/``critical`` → ``approaching_expiry``).
      The manager's ``approaching_expiry`` is the old LEAF_WARN_DAYS=21 rule; the
      enrich path already drops those warnings and rebuilds from cert_bands.
    - Non-expiry verdicts (``unhealthy``, ``missing``): kept; never replaced.
    - Missing or unknown manager health: ``unhealthy`` (manager always sends a
      health when its status helpers run; see report for paths that omit it).

    Round 1 only let the band worsen, which kept manager ``approaching_expiry``
    for two thirds of a 30-day MITM leaf life when the band was already ``ok``.
    """
    raw = str(manager_health or "").strip().lower()
    if raw not in _TRUSTED_COMPONENT_HEALTH:
        return "unhealthy"
    if raw in _MANAGER_NON_EXPIRY_HEALTH:
        return raw

    if band in {"warn", "critical"}:
        return "approaching_expiry"
    if band == "ok":
        return "healthy"
    return raw


def _enrich_status_payload(payload: dict[str, Any]) -> dict[str, Any]:
    """Attach lifetime / auto_renewed; expiry health/warnings come from cert_bands only."""
    leaf_life = float(payload.get("leaf_valid_days") or _LEAF_LIFETIME_DAYS)
    if isinstance(payload.get("leaf"), dict):
        prior_health = payload["leaf"].get("health")
        payload["leaf"] = enrich_cert_component(
            payload["leaf"], lifetime_days=leaf_life, auto_renewed=True
        )
        band = payload["leaf"].get("expiry_band")
        if band is not None:
            payload["leaf"]["health"] = merge_component_health_with_expiry_band(
                prior_health, band
            )
    if isinstance(payload.get("ca"), dict):
        prior_health = payload["ca"].get("health")
        ca_life = float(payload["ca"].get("lifetime_days") or _CA_LIFETIME_DAYS_DEFAULT)
        payload["ca"] = enrich_cert_component(
            payload["ca"], lifetime_days=ca_life, auto_renewed=False
        )
        band = payload["ca"].get("expiry_band")
        if band is not None:
            payload["ca"]["health"] = merge_component_health_with_expiry_band(
                prior_health, band
            )
    admin = payload.get("admin_ui")
    if isinstance(admin, dict):
        prior_health = admin.get("health")
        auto = admin_ui_is_auto_renewed(admin.get("source"))
        admin_life = float(admin.get("lifetime_days") or _ADMIN_UI_LIFETIME_DAYS)
        payload["admin_ui"] = enrich_cert_component(
            admin, lifetime_days=admin_life, auto_renewed=auto
        )
        band = payload["admin_ui"].get("expiry_band")
        if band is not None:
            payload["admin_ui"]["health"] = merge_component_health_with_expiry_band(
                prior_health, band
            )
        try:
            from .metrics_api import refresh_admin_ui_cert_gauges

            refresh_admin_ui_cert_gauges(auto_renewed=auto, lifetime_days=admin_life)
        except Exception:
            logger.debug("admin UI cert gauge refresh failed", exc_info=True)

    # Drop manager expiry warnings (LEAF_WARN_DAYS=21 path); rebuild from cert_bands.
    prior = [str(w) for w in (payload.get("warnings") or []) if str(w) not in _MANAGER_EXPIRY_WARNINGS]
    rebuilt: list[str] = list(prior)
    for key, warn_name in (
        ("leaf", "leaf_expiring"),
        ("ca", "ca_expiring"),
        ("admin_ui", "admin_ui_expiring"),
    ):
        comp = payload.get(key)
        if isinstance(comp, dict) and comp.get("expiry_band") in {"warn", "critical"}:
            rebuilt.append(warn_name)
    payload["warnings"] = rebuilt
    approaching = any(
        isinstance(payload.get(k), dict) and payload[k].get("expiry_band") in {"warn", "critical"}
        for k in ("leaf", "ca", "admin_ui")
    )
    payload["health"] = "approaching_expiry" if approaching else "healthy"

    payload.setdefault("warn_days", _leaf_warn_days())
    return payload


@router.get("/status")
async def certificates_status(
    principal: Identity = Depends(require_role("auditor")),
) -> dict[str, Any]:
    local = _local_status()
    code, remote = await _rotator_get("/v1/certs/status")
    if code == 200 and isinstance(remote, dict):
        remote["rotator_reachable"] = True
        remote["source"] = "cert_rotator"
        if "health" not in remote:
            remote["health"] = (
                "approaching_expiry" if remote.get("warnings") else "healthy"
            )
        remote.setdefault("warn_days", _leaf_warn_days())
        remote.setdefault("leaf_valid_days", _leaf_valid_days())
        await maybe_publish_ca_stage_timeout(remote)
        return _enrich_status_payload(remote)
    local["rotator_error"] = remote
    return _enrich_status_payload(local)


@router.get("/ca.pem")
async def download_ca(
    principal: Identity = Depends(require_role("admin")),
) -> Response:
    code, body = await _rotator_get("/v1/certs/ca.pem")
    if code == 200 and isinstance(body, str) and "BEGIN CERTIFICATE" in body:
        pem = body
    else:
        trust = load_trust_material()
        pem = trust.get("ca_cert_pem") or ""
        if not pem:
            raise HTTPException(status_code=404, detail="CA certificate not found")
    return Response(
        content=pem,
        media_type="application/x-pem-file",
        headers={"Content-Disposition": 'attachment; filename="amastan-ca.crt"'},
    )


@router.get("/ca/staged.pem")
async def download_staged_ca(
    principal: Identity = Depends(require_role("admin")),
) -> Response:
    code, body = await _rotator_get("/v1/certs/ca/staged.pem")
    if code == 200 and isinstance(body, str) and "BEGIN CERTIFICATE" in body:
        return Response(
            content=body,
            media_type="application/x-pem-file",
            headers={"Content-Disposition": 'attachment; filename="amastan-ca-staged.crt"'},
        )
    if code == 404:
        raise HTTPException(status_code=404, detail="No staged CA certificate")
    raise HTTPException(status_code=502, detail=body if body else "rotator unreachable")


@router.post("/leaf/rotate")
async def rotate_leaf(
    body: LeafRotateBody | None = None,
    request: Request = None,
    principal: Identity = Depends(require_role("admin")),
) -> dict[str, Any]:
    payload = body.to_payload() if body else {}
    audit = {k: payload[k] for k in ("common_name", "dns_sans", "ip_sans", "validity_days") if k in payload}

    async def perform() -> dict[str, Any]:
        code, remote = await _rotator_post("/v1/certs/leaf/rotate", payload)
        if code == 0:
            if payload:
                raise HTTPException(
                    status_code=502,
                    detail="rotator unreachable; custom leaf identity requires cert-rotator",
                )
            force = _certs_dir() / ".rotate" / "force"
            try:
                force.parent.mkdir(parents=True, exist_ok=True)
                force.write_text("1\n", encoding="utf-8")
            except Exception as e:
                raise HTTPException(status_code=502, detail=f"rotator unreachable: {e}") from e
            return {"status": "queued", "via": "force_file"}
        if code == 400:
            raise HTTPException(status_code=400, detail=remote)
        if code >= 400:
            raise HTTPException(status_code=502, detail=remote)
        return {"status": "ok", "result": remote}

    return await guarded_admin_change(
        request,
        user_id=principal.user_id,
        tenant_id=principal.tenant_id or "global",
        action="leaf_certificate_rotate",
        started_details=audit,
        perform=perform,
        completed_details=lambda out: {**audit, **(out if isinstance(out, dict) else {})},
    )


def _ca_fingerprints(remote: Any) -> dict[str, Any]:
    """Certificate fingerprints the rotator reports (public values), for the trail row."""
    if not isinstance(remote, dict):
        return {}
    return {k: v for k, v in remote.items() if "fingerprint" in str(k).lower() and isinstance(v, str)}


def _ca_staged_identity(remote: Any) -> tuple[str | None, str | None]:
    """Return (fingerprint, staged_at) from a rotator start/confirm/status payload."""
    if not isinstance(remote, dict):
        return None, None
    fp = remote.get("fingerprint_sha256")
    staged_at = remote.get("staged_at")
    timeout = remote.get("timeout_no_admin_action")
    if isinstance(timeout, dict) and not staged_at:
        staged_at = timeout.get("staged_at")
    rotation = remote.get("ca_rotation")
    if isinstance(rotation, dict):
        if not fp:
            fp = rotation.get("fingerprint_sha256")
        if not staged_at:
            staged_at = rotation.get("staged_at")
        rot_timeout = rotation.get("timeout_no_admin_action")
        if isinstance(rot_timeout, dict) and not staged_at:
            staged_at = rot_timeout.get("staged_at")
    fp_s = str(fp).strip() if isinstance(fp, str) and str(fp).strip() else None
    at_s = str(staged_at).strip() if isinstance(staged_at, str) and str(staged_at).strip() else None
    return fp_s, at_s


def _ca_change_task_id(remote: Any) -> str | None:
    """Task id for one guided CA change, derived from staged CA identity."""
    from .tasks.adapters import ca_task_id

    fp, staged_at = _ca_staged_identity(remote)
    if not fp and not staged_at:
        return None
    return ca_task_id(fingerprint=fp, staged_at=staged_at)


# W10 A9 (B-124, founder decision 8): stage, confirm and abort of the CA are superadmin only.
@router.post("/ca/rotate/start")
async def ca_rotate_start(
    body: CaStageBody,
    request: Request = None,
    principal: Identity = Depends(require_role("superadmin")),
) -> dict[str, Any]:
    payload = body.model_dump(exclude_none=True)

    async def perform() -> Any:
        code, remote = await _rotator_post("/v1/certs/ca/rotate/start", payload)
        if code == 400:
            raise HTTPException(status_code=400, detail=remote)
        if code != 200:
            raise HTTPException(status_code=502, detail=remote)
        return remote

    remote = await guarded_admin_change(
        request,
        user_id=principal.user_id,
        tenant_id=principal.tenant_id or "global",
        action="ca_rotation_start",
        started_details=payload,
        perform=perform,
        completed_details=lambda _r: payload,
    )
    try:
        from .tasks.adapters import (
            cancel_superseded_ca_change_tasks,
            mint_ca_task_id,
            publish_job_as_task,
            set_current_ca_change_task_id,
        )

        tenant_id = principal.tenant_id or "global"
        # One guided CA change in flight per box: cancel prior non-terminal rows first.
        await cancel_superseded_ca_change_tasks(tenant_id=tenant_id)
        # start response carries fingerprint_sha256 + staged_at (cert-rotator).
        # When the rotator omits them, mint a unique id so the row can still finish.
        job_id = _ca_change_task_id(remote) or mint_ca_task_id()
        await publish_job_as_task(
            kind="ca.change",
            job_id=job_id,
            started_by=principal.user_id or "admin",
            status="running",
            title_key="task.title.caChange",
            tenant_id=tenant_id,
        )
        await set_current_ca_change_task_id(tenant_id, job_id)
    except Exception:  # noqa: BLE001
        logger.exception("tasks adapter: ca.change publish failed")
    return remote if isinstance(remote, dict) else {"result": remote}


@router.post("/ca/rotate/confirm")
async def ca_rotate_confirm(
    body: ConfirmBody,
    request: Request = None,
    principal: Identity = Depends(require_role("superadmin")),
) -> dict[str, Any]:
    if not body.confirm:
        raise HTTPException(status_code=400, detail="confirm=true required")

    async def perform() -> Any:
        code, remote = await _rotator_post("/v1/certs/ca/rotate/confirm", {})
        if code != 200:
            raise HTTPException(status_code=502, detail=remote)
        return remote

    remote = await guarded_admin_change(
        request,
        user_id=principal.user_id,
        tenant_id=principal.tenant_id or "global",
        action="ca_rotation_confirm",
        started_details={"confirm": True},
        perform=perform,
        completed_details=lambda r: _ca_fingerprints(r),
    )
    try:
        from .tasks.adapters import finish_ca_change_tasks

        tenant_id = principal.tenant_id or "global"
        # Terminal publish via finish_ca_change_tasks → publish_job_as_task;
        # identity when present; recorded only if identity row was missing/minted.
        await finish_ca_change_tasks(
            tenant_id=tenant_id,
            started_by=principal.user_id or "admin",
            status="done",
            job_id=_ca_change_task_id(remote),
        )
    except Exception:  # noqa: BLE001
        logger.exception("tasks adapter: ca.change confirm publish failed")
    return remote if isinstance(remote, dict) else {"result": remote}


@router.post("/ca/rotate/abort")
async def ca_rotate_abort(
    request: Request = None,
    principal: Identity = Depends(require_role("superadmin")),
) -> dict[str, Any]:
    """Discard staged CA. Live root unchanged. Does not delete .ca-rotate/backup."""

    # Abort clears staged state; read identity from /v1/certs/status before perform.
    staged_identity: dict[str, Any] | None = None
    try:
        code, status_body = await _rotator_get("/v1/certs/status")
        if code == 200 and isinstance(status_body, dict):
            staged_identity = status_body
    except Exception:  # noqa: BLE001
        logger.debug("tasks adapter: could not read staged CA identity before abort", exc_info=True)

    async def perform() -> Any:
        code, remote = await _rotator_post("/v1/certs/ca/rotate/abort", {})
        if code == 404:
            raise HTTPException(status_code=404, detail=remote)
        if code != 200:
            raise HTTPException(status_code=502, detail=remote)
        return remote

    remote = await guarded_admin_change(
        request,
        user_id=principal.user_id,
        tenant_id=principal.tenant_id or "global",
        action="ca_rotation_abort",
        started_details={},
        perform=perform,
        completed_details=lambda r: _ca_fingerprints(r),
    )
    try:
        from .tasks.adapters import finish_ca_change_tasks

        tenant_id = principal.tenant_id or "global"
        # Terminal publish via finish_ca_change_tasks → publish_job_as_task;
        # identity when present; recorded only if identity row was missing/minted.
        await finish_ca_change_tasks(
            tenant_id=tenant_id,
            started_by=principal.user_id or "admin",
            status="cancelled",
            job_id=_ca_change_task_id(staged_identity),
        )
    except Exception:  # noqa: BLE001
        logger.exception("tasks adapter: ca.change abort publish failed")
    return remote if isinstance(remote, dict) else {"result": remote}


@router.get("/trust-summary")
async def trust_summary(
    principal: Identity = Depends(require_role("auditor")),
) -> dict[str, Any]:
    """Aggregate endpoint CA match counts for Certificates page."""
    trust = load_trust_material()
    current_fp = trust.get("ca_fingerprint") or ""
    counts = {"current": 0, "stale": 0, "unknown": 0, "total": 0}
    try:
        from .pilot import store

        rows = await store.list_endpoints(tenant_id="global", limit=500)  # type: ignore[attr-defined]
    except Exception:
        try:
            from .pilot.store import _endpoints_coll

            coll = _endpoints_coll()
            rows = []
            if coll is not None:
                cursor = coll.find({"status": "active"}).limit(500)
                rows = await cursor.to_list(length=500)
        except Exception:
            rows = []
    for doc in rows or []:
        counts["total"] += 1
        telem = doc.get("telemetry") or {}
        fp = str(telem.get("ca_fingerprint") or "").strip()
        ca_ok = telem.get("ca_ok")
        if not fp and ca_ok is None:
            counts["unknown"] += 1
        elif current_fp and fp and fp.upper() == current_fp.upper():
            counts["current"] += 1
        elif ca_ok is False or (fp and current_fp and fp.upper() != current_fp.upper()):
            counts["stale"] += 1
        else:
            counts["unknown"] += 1
    # W2-PF11: during a staged rotation, who already holds the new CA (the confirm dialog says how
    # many have not); after it, who trusts the live CA neither as pinned nor as next.
    from .pilot import ca_transition as ct

    live_sha = ct.ca_sha256_of_pem(trust.get("ca_cert_pem") or "")
    staged_pem = await staged_ca_for_agents()
    rotation = None
    if staged_pem:
        staged_sha = ct.ca_sha256_of_pem(staged_pem)
        rotation = {"staged_ca_sha256": staged_sha, "acknowledged": 0, "not_acknowledged": 0, "unknown": 0}
        for doc in rows or []:
            rotation[ct.acknowledgement(doc.get("telemetry") or {}, staged_sha)] += 1
    needs = sum(1 for doc in rows or [] if ct.reenrol_needed(doc.get("telemetry") or {}, live_sha))
    return {
        "current_ca_fingerprint": current_fp,
        "endpoints": counts,
        "mdm_hint": True,
        "rotation": rotation,
        "needs_reenrolment": needs,
    }
