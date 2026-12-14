"""Download public phishing feeds into the git-ignored workspace.

Does not search secret folders. Exits non-zero if a required *local* corpus
file is missing; public-feed HTTP failures are recorded and skipped.
"""
from __future__ import annotations

import sys
import urllib.request
from pathlib import Path

from . import paths


def _fetch(url: str, dest: Path, timeout: int = 45) -> tuple[bool, str]:
    dest.parent.mkdir(parents=True, exist_ok=True)
    req = urllib.request.Request(url, headers={"User-Agent": "amastan-ai-retrain/23"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:  # noqa: S310 — public feed
            body = resp.read()
        dest.write_bytes(body)
        lines = body.decode("utf-8", errors="replace").count("\n")
        return True, f"ok {dest.name} bytes={len(body)} lines~{lines}"
    except Exception as exc:  # noqa: BLE001 — caller records honest skip
        return False, f"FAIL {url} -> {type(exc).__name__}: {exc}"


def ensure_local_corpora() -> list[str]:
    missing: list[str] = []
    for p, why in [
        (paths.URLS_JSON, "ealvaradob URLs"),
        (paths.WEBS_JSON, "ealvaradob website HTML"),
        (paths.TRANCO_TOP1M, "Tranco top-1m CSV"),
        (paths.TRANCO_GOOD_2000, "Tranco good-URL bed"),
        (paths.TRANCO_LONGTAIL_1000, "Tranco long-tail bed"),
        (paths.PHISHING_PRIMARY, "A2b phishing-primary"),
        (paths.DISTILBERT / "model.safetensors", "DistilBERT weights"),
        (paths.DEBERTA_V3 / "pytorch_model.bin", "DeBERTa-v3 weights"),
        (paths.EDGE_TODAY_ONNX, "today edge_ai keep3 ONNX"),
        (paths.EDGE_TODAY_TOK / "tokenizer.json", "today edge_ai tokenizer"),
    ]:
        if not p.is_file():
            missing.append(f"{why}: {p}")
    return missing


def main() -> int:
    missing = ensure_local_corpora()
    if missing:
        print("MISSING required local assets (will not rummage secret folders):", file=sys.stderr)
        for row in missing:
            print(f"  - {row}", file=sys.stderr)
        return 2

    fresh_dir = paths.run_subdir("feeds")
    notes = []
    ok, msg = _fetch(paths.OPENPHISH_URL, fresh_dir / "openphish-fresh.txt")
    notes.append(msg)
    ok2, msg2 = _fetch(paths.PHISHUNT_URL, fresh_dir / "phishunt-fresh.txt")
    notes.append(msg2)
    (fresh_dir / "fetch-log.txt").write_text("\n".join(notes) + "\n")
    print("\n".join(notes))
    if not ok and not ok2:
        print("both fresh phishing feeds failed", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
