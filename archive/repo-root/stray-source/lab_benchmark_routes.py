"""Lab-only HTTP echo targets for proxy load tests (no external httpbin dependency)."""

from __future__ import annotations

import asyncio
from collections.abc import AsyncIterator

from fastapi import APIRouter, HTTPException, Request, status
from fastapi.responses import Response, StreamingResponse

from . import config

router = APIRouter()

_MAX_BYTES = 8 * 1024 * 1024
_CHUNK = 64 * 1024
_payload_cache: dict[int, bytes] = {}


def _payload(size: int) -> bytes:
    if size not in _payload_cache:
        _payload_cache[size] = b"x" * size
    return _payload_cache[size]


@router.post("/lab/benchmark/upload")
async def lab_benchmark_upload(request: Request) -> dict:
    """Accept POST body through the SWG proxy; returns byte count."""
    if not config.LAB_BENCHMARK_UPLOAD:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Not enabled")
    body = await request.body()
    return {"ok": True, "bytes": len(body)}


@router.get("/lab/benchmark/bytes/{size}")
async def lab_benchmark_bytes(size: int) -> Response:
    """Return a fixed-size body (download workload through proxy)."""
    if not config.LAB_BENCHMARK_UPLOAD:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Not enabled")
    if size < 1 or size > _MAX_BYTES:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Invalid size")
    return Response(content=_payload(size), media_type="application/octet-stream")


async def _stream_chunks(size: int) -> AsyncIterator[bytes]:
    sent = 0
    while sent < size:
        n = min(_CHUNK, size - sent)
        yield _payload(n)[:n]
        sent += n
        await asyncio.sleep(0)


@router.get("/lab/benchmark/stream/{size}")
async def lab_benchmark_stream(size: int) -> StreamingResponse:
    """Chunked download (stream workload through proxy)."""
    if not config.LAB_BENCHMARK_UPLOAD:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Not enabled")
    if size < 1 or size > _MAX_BYTES:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Invalid size")
    return StreamingResponse(_stream_chunks(size), media_type="application/octet-stream")
