"""Legacy DLP admin path redirects (FA-083)."""
from fastapi import APIRouter
from fastapi.responses import RedirectResponse

router = APIRouter(include_in_schema=False, tags=["dlp-legacy"])


@router.api_route("/admin/dlp/{path:path}", methods=["GET", "POST", "PUT", "DELETE", "PATCH"])
async def legacy_admin_dlp(path: str):
    return RedirectResponse(url=f"/api/v1/admin/dlp/{path}", status_code=308)


@router.api_route("/api/admin/dlp/{path:path}", methods=["GET", "POST", "PUT", "DELETE", "PATCH"])
async def legacy_api_admin_dlp(path: str):
    return RedirectResponse(url=f"/api/v1/admin/dlp/{path}", status_code=308)
