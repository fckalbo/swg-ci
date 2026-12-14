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

if _os.getenv("SENTENCE_MODEL_EAGER", "true").lower() in ("1", "true", "yes"):
    try:
        from app.classifier_ml import init_sentence_model as _init_sentence_model

        _init_sentence_model()
    except Exception:
        pass
