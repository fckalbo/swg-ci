"""Lab-only HTTP echo targets for proxy load tests (no external httpbin dependency)."""

from __future__ import annotations

import asyncio
import time
from collections.abc import AsyncIterator

from fastapi import APIRouter, HTTPException, Request, status
from fastapi.responses import JSONResponse, Response, StreamingResponse

from . import config

router = APIRouter()

_MAX_BYTES = 8 * 1024 * 1024
_CHUNK = 64 * 1024
_payload_cache: dict[int, bytes] = {}


def _payload(size: int) -> bytes:
    if size not in _payload_cache:
        _payload_cache[size] = b"x" * size
    return _payload_cache[size]


def _bench_timing_headers(start: float) -> dict[str, str]:
    ms = (time.perf_counter() - start) * 1000
    return {"Server-Timing": f"sidecar;dur={ms:.3f}"}


@router.post("/lab/benchmark/upload")
async def lab_benchmark_upload(request: Request):
    """Accept POST body through the SWG proxy; returns byte count."""
    if not config.LAB_BENCHMARK_UPLOAD:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Not enabled")
    t0 = time.perf_counter()
    body = await request.body()
    return JSONResponse(
        content={"ok": True, "bytes": len(body)},
        headers=_bench_timing_headers(t0),
    )


@router.get("/lab/benchmark/bytes/{size}")
async def lab_benchmark_bytes(size: int) -> Response:
    """Return a fixed-size body (download workload through proxy)."""
    if not config.LAB_BENCHMARK_UPLOAD:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Not enabled")
    if size < 1 or size > _MAX_BYTES:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Invalid size")
    t0 = time.perf_counter()
    content = _payload(size)
    headers = _bench_timing_headers(t0)
    headers["Content-Type"] = "application/octet-stream"
    return Response(content=content, headers=headers)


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
    t0 = time.perf_counter()

    async def _timed_stream() -> AsyncIterator[bytes]:
        async for chunk in _stream_chunks(size):
            yield chunk

    return StreamingResponse(
        _timed_stream(),
        media_type="application/octet-stream",
        headers=_bench_timing_headers(t0),
    )
