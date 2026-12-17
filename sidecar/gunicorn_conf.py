"""Gunicorn lifecycle hooks for Prometheus multiprocess metrics (Gunicorn -w N)."""
from __future__ import annotations

import os
import shutil

_MULTIPROC_DIR = os.environ.get("PROMETHEUS_MULTIPROC_DIR", "")


def on_starting(_server) -> None:
    if not _MULTIPROC_DIR:
        return
    shutil.rmtree(_MULTIPROC_DIR, ignore_errors=True)
    os.makedirs(_MULTIPROC_DIR, exist_ok=True)


def child_exit(_server, worker) -> None:
    if not _MULTIPROC_DIR:
        return
    from prometheus_client import multiprocess

    multiprocess.mark_process_dead(worker.pid)


# FA-074: load app in master before fork so SentenceTransformer weights are shared (CoW).
preload_app = True

# FA-074: preload embedding model in master when eager (reduces per-worker RSS).
import os as _os

# init_sentence_model is a coroutine (since 2026-06-30): calling it without running it only made a
# never-awaited coroutine, so every worker loaded its own copy (proof33 Lite run 5: sidecar-a at
# 1.3 GiB of 1.5 GiB idle with 2 workers). Run it to completion in the master, before fork; the
# workers' lifespan then finds the model loaded. asyncio.run shuts its default executor (the
# to_thread worker) down before returning, so no thread is left running across fork.
if _os.getenv("SENTENCE_MODEL_EAGER", "true").lower() in ("1", "true", "yes"):
    try:
        import asyncio as _asyncio

        from app.classifier_ml import init_sentence_model as _init_sentence_model

        _asyncio.run(_init_sentence_model())
    except Exception:  # noqa: BLE001 - a failed preload only costs memory: each worker loads it
        import logging as _logging

        _logging.getLogger("gunicorn.error").warning(
            "sentence model preload in the master failed; each worker loads its own copy", exc_info=True
        )

# gunicorn 26 opens a control socket by default (/.gunicorn/gunicorn.ctl). The sidecar does not use
# it, and as uid 10005 with / not writable it only logged "Permission denied" at every start.
control_socket_disable = True
