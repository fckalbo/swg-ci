"""High-level license activation API."""

from __future__ import annotations

import logging

from .floor import replaced_licence_audit
from .identity import binding_problem
from .schema import LicenseContext, LicensePayload, LicenseStatus
from .store import clear_active_license, get_active_lic_id, resolve_license_context, save_active_license
from .verify import verify_license_token

logger = logging.getLogger(__name__)


class LicenseManager:
    """Verify vendor-signed tokens and persist the active deployment license."""

    def __init__(self, *, public_key_path: str | None = None) -> None:
        self._public_key_path = public_key_path

    def verify_token(
        self,
        token: str,
        *,
        now: int | None = None,
    ) -> tuple[LicensePayload, LicenseStatus, str]:
        return verify_license_token(
            token,
            public_key_path=self._public_key_path,
            now=now,
        )

    async def activate(self, token: str, *, actor: str = "system") -> LicenseContext:
        from .clock_guard import UNVERIFIED_MESSAGE, advance_licence_clock

        # W6F LABA-12: judged on the licence clock (never runs backwards), not refused for it.
        clock = await advance_licence_clock()
        if not clock.verified:
            # Round 3: a licence is on the box and no copy of its licence clock can be read. Pasting
            # a licence must not start the licence clock again from the wall clock.
            return LicenseContext(status=LicenseStatus.UNVERIFIED, message=UNVERIFIED_MESSAGE)
        payload, status, message = self.verify_token(token, now=clock.licence_now)
        if status not in (LicenseStatus.ACTIVE, LicenseStatus.GRACE):
            return LicenseContext(status=status, payload=payload, message=message)

        problem = await binding_problem(payload.deployment_id, pack_type=payload.pack_type)
        if problem:
            return LicenseContext(
                status=LicenseStatus.INVALID,
                payload=payload,
                message=problem,
            )

        old_lic = await get_active_lic_id()
        replaced = replaced_licence_audit(await resolve_license_context(), old_lic)  # OPS-05 r3
        await save_active_license(token, payload)
        logger.info(
            "Activated license lic_id=%s features=%s deployment_id=%s",
            payload.lic_id,
            payload.enabled_features,
            payload.deployment_id,
        )
        await _audit_activation(
            replaced=replaced,
            old_lic_id=old_lic,
            new_lic_id=payload.lic_id,
            deployment_id=payload.deployment_id,
            pack_type=payload.pack_type,
            actor=actor,
        )
        return LicenseContext(status=status, payload=payload, message=message)

    async def deactivate(self) -> None:
        await clear_active_license()

    async def get_context(self, *, force_refresh: bool = False) -> LicenseContext:
        return await resolve_license_context(force_refresh=force_refresh)


async def _audit_activation(
    *,
    replaced: dict | None = None,
    old_lic_id: str | None,
    new_lic_id: str,
    deployment_id: str,
    pack_type: str,
    actor: str = "system",
) -> None:
    """Best-effort chained admin audit (L6); never fail activation."""
    try:
        from .. import database
        from ..admin_audit_chain import append_admin_audit_entry

        coll = getattr(database, "admin_audit_collection", None)
        meta = getattr(database, "admin_audit_meta_collection", None)
        if coll is None or meta is None:
            return
        await append_admin_audit_entry(
            coll,
            meta_coll=meta,
            user_id=actor or "system",
            tenant_id="global",
            action="license.activated",
            details={
                "old_lic_id": old_lic_id,
                "new_lic_id": new_lic_id,
                "deployment_id": deployment_id,
                "pack_type": pack_type,
                **(replaced or {}),
            },
        )
    except Exception as exc:
        logger.warning("license activation audit skipped: %s", type(exc).__name__)
