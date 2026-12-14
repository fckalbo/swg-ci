"""End-to-end retraining pipeline (laptop GPU). Does not deploy or touch classifier*.py."""
from __future__ import annotations

import argparse
import json
import subprocess
import sys
from pathlib import Path

from . import paths
from .fetch_feeds import ensure_local_corpora, main as fetch_main


def _run(mod: str, extra: list[str] | None = None) -> None:
    cmd = [sys.executable, "-m", mod, *(extra or [])]
    print("+", " ".join(cmd), flush=True)
    proc = subprocess.run(cmd, cwd=str(Path(__file__).resolve().parents[1]))
    if proc.returncode != 0:
        raise SystemExit(proc.returncode)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--skip-train", action="store_true")
    ap.add_argument("--url-only", action="store_true")
    ap.add_argument("--page-only", action="store_true")
    args = ap.parse_args()

    missing = ensure_local_corpora()
    if missing:
        print("MISSING required local assets:", file=sys.stderr)
        for row in missing:
            print(f"  - {row}", file=sys.stderr)
        return 2

    rc = fetch_main()
    if rc != 0:
        return rc
    _run("train.dataset_build")
    if args.skip_train:
        return 0
    if not args.page_only:
        _run("train.train_url")
        _run("train.export_onnx", ["--which", "url"])
        _run("train.calibrate")
    if not args.url_only:
        _run("train.train_page")
        _run("train.export_onnx", ["--which", "page"])
    _run("train.eval_models")
    print(json.dumps({"run_dir": str(paths.RUN_DIR)}, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
