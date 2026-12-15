#!/usr/bin/env python3
"""Emit CycloneDX and/or SPDX SBOM JSON for a release image set (F-024).

Input is a JSON document listing release_tag, git_ref, images[{name,digest}],
and optional inputs[{name,digest|version}] (Wasm filter, agent tree, …).

No network. No private keys. Missing input or empty image list fails.
"""

from __future__ import annotations

import argparse
import json
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


def die(msg: str) -> None:
    print(f"emit-release-sbom: {msg}", file=sys.stderr)
    raise SystemExit(1)


def _sha256_alg_value(digest: str) -> str:
    d = digest.strip()
    if d.startswith("sha256:"):
        return d.split(":", 1)[1]
    return d


def load_input(path: Path) -> dict[str, Any]:
    if not path.is_file():
        die(f"input not found: {path}")
    try:
        doc = json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        die(f"invalid JSON in {path}: {exc}")
    if not isinstance(doc, dict):
        die("input root must be an object")
    images = doc.get("images")
    if not isinstance(images, list) or not images:
        die("input.images must be a non-empty list")
    for img in images:
        if not isinstance(img, dict) or not img.get("name") or not img.get("digest"):
            die(f"each image needs name and digest: {img!r}")
        if "sha256:" not in str(img["digest"]):
            die(f"image digest must be sha256:…: {img!r}")
    if not str(doc.get("release_tag") or "").strip():
        die("input.release_tag is required")
    return doc


def cyclonedx_doc(doc: dict[str, Any]) -> dict[str, Any]:
    now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    components: list[dict[str, Any]] = []
    for img in doc["images"]:
        digest = str(img["digest"])
        components.append(
            {
                "type": "container",
                "name": img["name"],
                "version": digest,
                "hashes": [{"alg": "SHA-256", "content": _sha256_alg_value(digest)}],
            }
        )
    for inp in doc.get("inputs") or []:
        if not isinstance(inp, dict) or not inp.get("name"):
            die(f"each input needs name: {inp!r}")
        entry: dict[str, Any] = {
            "type": "file" if str(inp["name"]).endswith((".wasm", ".bin")) else "library",
            "name": inp["name"],
        }
        if inp.get("digest"):
            digest = str(inp["digest"])
            entry["version"] = digest
            entry["hashes"] = [{"alg": "SHA-256", "content": _sha256_alg_value(digest)}]
        elif inp.get("version"):
            entry["version"] = str(inp["version"])
        else:
            die(f"input needs digest or version: {inp!r}")
        components.append(entry)

    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "version": 1,
        "metadata": {
            "timestamp": now,
            "component": {
                "type": "application",
                "name": "amastan-ai-swg",
                "version": str(doc["release_tag"]),
            },
            "properties": [
                {"name": "amastan:git_ref", "value": str(doc.get("git_ref") or "")},
            ],
        },
        "components": components,
    }


def spdx_doc(doc: dict[str, Any]) -> dict[str, Any]:
    now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    packages: list[dict[str, Any]] = [
        {
            "SPDXID": "SPDXRef-DOCUMENT-ROOT",
            "name": "amastan-ai-swg",
            "versionInfo": str(doc["release_tag"]),
            "downloadLocation": "NOASSERTION",
            "filesAnalyzed": False,
        }
    ]
    for i, img in enumerate(doc["images"], start=1):
        digest = str(img["digest"])
        packages.append(
            {
                "SPDXID": f"SPDXRef-Image-{i}",
                "name": img["name"],
                "versionInfo": digest,
                "downloadLocation": "NOASSERTION",
                "filesAnalyzed": False,
                "checksums": [
                    {"algorithm": "SHA256", "checksumValue": _sha256_alg_value(digest)}
                ],
            }
        )
    for i, inp in enumerate(doc.get("inputs") or [], start=1):
        pkg: dict[str, Any] = {
            "SPDXID": f"SPDXRef-Input-{i}",
            "name": inp["name"],
            "downloadLocation": "NOASSERTION",
            "filesAnalyzed": False,
        }
        if inp.get("digest"):
            digest = str(inp["digest"])
            pkg["versionInfo"] = digest
            pkg["checksums"] = [
                {"algorithm": "SHA256", "checksumValue": _sha256_alg_value(digest)}
            ]
        else:
            pkg["versionInfo"] = str(inp.get("version") or "NOASSERTION")
        packages.append(pkg)

    return {
        "spdxVersion": "SPDX-2.3",
        "dataLicense": "CC0-1.0",
        "SPDXID": "SPDXRef-DOCUMENT",
        "name": f"amastan-ai-swg-{doc['release_tag']}",
        "documentNamespace": f"https://amastan.local/spdx/{doc['release_tag']}",
        "creationInfo": {
            "created": now,
            "creators": ["Tool: emit-release-sbom.py"],
        },
        "packages": packages,
    }


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--input", required=True, help="Release image fixture / manifest JSON")
    ap.add_argument("--out-dir", required=True, help="Directory for SBOM files")
    ap.add_argument(
        "--formats",
        default="cyclonedx,spdx",
        help="Comma list: cyclonedx and/or spdx (default both)",
    )
    args = ap.parse_args(argv)

    doc = load_input(Path(args.input))
    out_dir = Path(args.out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)

    formats = {f.strip().lower() for f in str(args.formats).split(",") if f.strip()}
    if not formats:
        die("--formats is empty")
    unknown = formats - {"cyclonedx", "spdx"}
    if unknown:
        die(f"unknown formats: {sorted(unknown)}")

    if "cyclonedx" in formats:
        path = out_dir / "sbom.cyclonedx.json"
        path.write_text(json.dumps(cyclonedx_doc(doc), indent=2) + "\n", encoding="utf-8")
        print(f"emit-release-sbom: wrote {path}", file=sys.stderr)
    if "spdx" in formats:
        path = out_dir / "sbom.spdx.json"
        path.write_text(json.dumps(spdx_doc(doc), indent=2) + "\n", encoding="utf-8")
        print(f"emit-release-sbom: wrote {path}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
