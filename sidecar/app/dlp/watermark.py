"""Outbound PDF stamp helpers (attribution metadata for the agent log).

Full PDF rewriting is optional (pypdf). When unavailable, returns a text stamp
payload the endpoint agent can record as a sidecar ``.swg-wm.txt`` next to the
file. This does **not** mark or watermark the file contents for the user; the
agent logs the stamp for attribution.
"""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any


def build_watermark_stamp(
    *,
    user_id: str,
    device_id: str,
    tenant_id: str,
    sensitivity_class: str = "Confidential",
) -> dict[str, Any]:
    ts = datetime.now(UTC).strftime("%Y-%m-%dT%H:%MZ")
    line = f"SWG-DLP {sensitivity_class} | user={user_id} | device={device_id} | tenant={tenant_id} | {ts}"
    return {
        "stamp_text": line,
        "user_id": user_id,
        "device_id": device_id,
        "tenant_id": tenant_id,
        "sensitivity_class": sensitivity_class,
        "timestamp": ts,
    }


def try_watermark_pdf(blob: bytes, stamp: dict[str, Any]) -> bytes | None:
    """Return PDF bytes with attribution metadata when pypdf can annotate; else None.

    Metadata only — does not draw a visible mark on the page.
    """
    try:
        from io import BytesIO

        from pypdf import PdfReader, PdfWriter  # type: ignore[import-not-found]
    except Exception:
        return None

    try:
        reader = PdfReader(BytesIO(blob))
        writer = PdfWriter()
        text = stamp.get("stamp_text") or "SWG-DLP"
        for page in reader.pages:
            writer.add_page(page)
        # Metadata attribution always applied.
        writer.add_metadata(
            {
                "/SWG_DLP_Stamp": text,
                "/SWG_DLP_User": str(stamp.get("user_id") or ""),
                "/SWG_DLP_Device": str(stamp.get("device_id") or ""),
            }
        )
        out = BytesIO()
        writer.write(out)
        return out.getvalue()
    except Exception:
        return None


def encrypt_to_usb_container_stub(
    *,
    file_name: str,
    file_hash: str,
    user_id: str,
) -> dict[str, Any]:
    """Describe an encrypt-to-USB action for the agent (container format v1).

    The agent performs local AES wrapping; sidecar only records intent/metadata.
    """
    return {
        "format": "swg-usb-container-v1",
        "file_name": file_name,
        "file_hash": file_hash,
        "owner": user_id,
        "algorithm": "AES-256-GCM",
        "note": "Agent wraps file locally; key escrow is tenant-managed.",
    }
