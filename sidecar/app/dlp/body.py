"""HTTP request body extraction for DLP ingress (streaming-safe)."""

from __future__ import annotations

from collections.abc import AsyncIterator

from starlette.datastructures import UploadFile
from starlette.requests import Request


async def _upload_file_chunks(upload: UploadFile, chunk_size: int = 65536) -> AsyncIterator[bytes]:
    try:
        while True:
            piece = await upload.read(chunk_size)
            if not piece:
                break
            yield piece
    finally:
        await upload.close()


async def open_request_body_stream(
    request: Request,
) -> tuple[AsyncIterator[bytes], int | None, str | None]:
    """Return (byte_stream, content_length, filename) from raw body or multipart upload."""
    content_type = (request.headers.get("content-type") or "").lower()
    cl_header = request.headers.get("content-length")
    content_length: int | None = None
    if cl_header and cl_header.isdigit():
        content_length = int(cl_header)

    if "multipart/form-data" in content_type:
        form = await request.form()
        upload = form.get("file")
        if isinstance(upload, UploadFile):
            filename = upload.filename
            return _upload_file_chunks(upload), content_length, filename
        for key in ("text", "payload", "data"):
            field = form.get(key)
            if field is not None:
                data = field if isinstance(field, bytes) else str(field).encode("utf-8")

                async def _once() -> AsyncIterator[bytes]:
                    yield data

                return _once(), len(data), None

    async def _raw() -> AsyncIterator[bytes]:
        async for chunk in request.stream():
            if chunk:
                yield chunk

    return _raw(), content_length, None


async def read_fast_path_stream(
    stream: AsyncIterator[bytes],
    *,
    max_sync_bytes: int,
) -> tuple[bytes, AsyncIterator[bytes] | None]:
    """Read up to ``max_sync_bytes``; return remainder stream when over budget."""
    if max_sync_bytes < 0:
        raise ValueError("max_sync_bytes must be >= 0")
    parts: list[bytes] = []
    total = 0
    async for chunk in stream:
        if total + len(chunk) <= max_sync_bytes:
            parts.append(chunk)
            total += len(chunk)
            continue
        allowed = max_sync_bytes - total
        head = chunk[:allowed]
        tail = chunk[allowed:]
        if head:
            parts.append(head)
            total += len(head)

        async def _rest(first: bytes, it: AsyncIterator[bytes]) -> AsyncIterator[bytes]:
            if first:
                yield first
            async for c in it:
                if c:
                    yield c

        return b"".join(parts), _rest(tail, stream)
    return b"".join(parts), None
