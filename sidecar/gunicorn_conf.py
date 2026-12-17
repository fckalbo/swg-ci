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


# Load the app in the master before fork (shared imports; the model itself loads per worker).
preload_app = True

# FA-074 (2026-07-10) meant to load the SentenceTransformer here, in the master, so forked workers
# would share it. It called the coroutine init_sentence_model() without running it, so it never loaded
# anything: every release so far has had each worker load its own copy in its lifespan (main.py), and
# the only effect was a "coroutine was never awaited" warning at every start. It is removed, not run:
# loading the model here leaves a tqdm monitor thread and torch's thread pools alive across gunicorn's
# fork (grok fx34-review P2). A shared preload needs its own fork-safe design and a measured proof.

# gunicorn 26 opens a control socket by default (/.gunicorn/gunicorn.ctl). The sidecar does not use
# it, and as uid 10005 with / not writable it only logged "Permission denied" at every start.
control_socket_disable = True
