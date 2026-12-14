"""Build a de-duplicated URL + page dataset with a strict registered-domain split.

Held-out test domains (never in train/val):
  * Tranco top-2000 good-URL bed
  * Tranco long-tail 1000
  * A2b phishing-primary
  * Fresh OpenPhish + Phishunt feeds fetched at run time
"""
from __future__ import annotations

import csv
import gzip
import hashlib
import json
import sys
from collections import Counter, defaultdict
from pathlib import Path

from . import paths
from .io_jsonl import write_jsonl
from .page_features import page_model_text
from .registered_domain import registered_domain
from .url_normalize import canonicalize_url, url_model_text

SEED = "amastan-ai-retrain-2026-11-10"
MAX_URLS_PER_DOMAIN = 4
MAX_TRAIN_PER_CLASS = 50_000
MAX_VAL_PER_CLASS = 6_000
# Official held-out beds. Other corpus rows whose domain is held out are dropped
# (so google.com's 50 Kaggle paths do not swamp Tranco-2000 FPR).
BED_SOURCES = frozenset(
    {
        "tranco_top2000",
        "tranco_longtail",
        "phishing_primary",
        "openphish_fresh",
        "phishunt_fresh",
    }
)


def _lines(path: Path) -> list[str]:
    return [
        ln.strip()
        for ln in path.read_text(encoding="utf-8", errors="replace").splitlines()
        if ln.strip() and not ln.startswith("#")
    ]


def _domain_bucket(domain: str) -> int:
    h = hashlib.sha256(f"{SEED}|{domain}".encode()).hexdigest()
    return int(h[:8], 16)


def _load_holdout_domains() -> dict[str, str]:
    """domain -> reason (first source wins)."""
    mapping: dict[str, str] = {}

    def add(urls: list[str], reason: str) -> None:
        for u in urls:
            d = registered_domain(u)
            if d and d not in mapping:
                mapping[d] = reason

    add(_lines(paths.TRANCO_GOOD_2000), "tranco_top2000")
    add(_lines(paths.TRANCO_LONGTAIL_1000), "tranco_longtail")
    add(_lines(paths.PHISHING_PRIMARY), "phishing_primary")
    fresh_dir = paths.RUN_DIR / "feeds"
    for name, reason in (
        ("openphish-fresh.txt", "openphish_fresh"),
        ("phishunt-fresh.txt", "phishunt_fresh"),
    ):
        fp = fresh_dir / name
        if fp.is_file():
            add(_lines(fp), reason)
    return mapping


def _row(url: str, label: int, source: str, kind: str, extra: dict | None = None) -> dict | None:
    canon = canonicalize_url(url)
    if not canon:
        return None
    domain = registered_domain(canon)
    if not domain:
        return None
    text = url_model_text(canon) if kind == "url" else (extra or {}).get("text") or url_model_text(canon)
    if not text:
        return None
    rec = {
        "url": canon,
        "raw_url": url,
        "text": text,
        "domain": domain,
        "label": int(label),
        "source": source,
        "kind": kind,
    }
    if extra:
        for k, v in extra.items():
            rec.setdefault(k, v)
    return rec


def _assign_split(domain: str, holdout: dict[str, str]) -> str:
    if domain in holdout:
        return "test"
    return "val" if _domain_bucket(domain) % 10 == 0 else "train"


def _load_tranco_ranks() -> list[tuple[int, str]]:
    rows = []
    with paths.TRANCO_TOP1M.open(encoding="utf-8", errors="replace", newline="") as fh:
        reader = csv.reader(fh)
        for rec in reader:
            if len(rec) < 2:
                continue
            try:
                rank = int(rec[0])
            except ValueError:
                continue
            host = rec[1].strip().lower()
            if host:
                rows.append((rank, host))
    return rows


def _load_urls_json(limit: int | None = None) -> list[dict]:
    data = json.loads(paths.URLS_JSON.read_text(encoding="utf-8"))
    if limit:
        data = data[:limit]
    out = []
    for item in data:
        rec = _row(item.get("text", ""), int(item.get("label", 0)), "ealvaradob_urls", "url")
        if rec:
            out.append(rec)
    return out


def _load_phishtank() -> list[dict]:
    if not paths.PHISHTANK_GZ.is_file():
        return []
    out = []
    with gzip.open(paths.PHISHTANK_GZ, "rt", encoding="utf-8", errors="replace") as fh:
        reader = csv.DictReader(fh)
        for rec in reader:
            url = rec.get("url") or ""
            if (rec.get("verified") or "").lower() != "yes":
                continue
            row = _row(url, 1, "phishtank", "url")
            if row:
                out.append(row)
    return out


def _load_feed_file(path: Path, source: str, label: int) -> list[dict]:
    if not path.is_file():
        return []
    out = []
    for u in _lines(path):
        rec = _row(u, label, source, "url")
        if rec:
            out.append(rec)
    return out


def _dedup_cap(rows: list[dict], holdout: dict[str, str]) -> list[dict]:
    """Unique canonical URL; cap URLs per domain; assign split."""
    seen_url: set[str] = set()
    per_domain: dict[str, int] = defaultdict(int)
    out: list[dict] = []
    for rec in rows:
        key = rec["url"]
        if key in seen_url:
            continue
        seen_url.add(key)
        rec["split"] = _assign_split(rec["domain"], holdout)
        rec["holdout_reason"] = holdout.get(rec["domain"], "")
        if rec["split"] == "test" and rec["source"] not in BED_SOURCES:
            continue
        if rec["split"] != "test":
            if per_domain[rec["domain"]] >= MAX_URLS_PER_DOMAIN:
                continue
            per_domain[rec["domain"]] += 1
        out.append(rec)
    return out


def _balance_split(rows: list[dict], split: str, cap: int) -> list[dict]:
    by_label: dict[int, list[dict]] = {0: [], 1: []}
    for r in rows:
        if r["split"] == split:
            by_label[int(r["label"])].append(r)
    picked: list[dict] = []
    for label, bucket in by_label.items():
        bucket.sort(key=lambda r: (r["domain"], r["url"]))
        # Prefer domain diversity: one pass taking first URL per domain, then fill.
        seen_d: set[str] = set()
        diverse: list[dict] = []
        rest: list[dict] = []
        for rec in bucket:
            if rec["domain"] not in seen_d:
                diverse.append(rec)
                seen_d.add(rec["domain"])
            else:
                rest.append(rec)
        ordered = diverse + rest
        picked.extend(ordered[:cap])
    return picked


def build_url_dataset() -> dict:
    holdout = _load_holdout_domains()
    parts: list[dict] = []

    # Held-out beds first so they exist even if urls.json never mentioned them.
    for u in _lines(paths.TRANCO_GOOD_2000):
        rec = _row(u, 0, "tranco_top2000", "url")
        if rec:
            parts.append(rec)
    for u in _lines(paths.TRANCO_LONGTAIL_1000):
        rec = _row(u, 0, "tranco_longtail", "url")
        if rec:
            parts.append(rec)
    parts.extend(_load_feed_file(paths.PHISHING_PRIMARY, "phishing_primary", 1))
    fresh_dir = paths.RUN_DIR / "feeds"
    parts.extend(_load_feed_file(fresh_dir / "openphish-fresh.txt", "openphish_fresh", 1))
    parts.extend(_load_feed_file(fresh_dir / "phishunt-fresh.txt", "phishunt_fresh", 1))

    # Train/val benign from Tranco ranks 5_001–400_000 (not top-2000, not long-tail test band).
    for rank, host in _load_tranco_ranks():
        if rank < 5001 or rank > 400_000:
            continue
        rec = _row(f"http://{host}/", 0, "tranco_train_band", "url", extra={"tranco_rank": rank})
        if rec:
            parts.append(rec)

    parts.extend(_load_urls_json())
    parts.extend(_load_phishtank())
    if paths.OPENPHISH_SNAP.is_file():
        parts.extend(_load_feed_file(paths.OPENPHISH_SNAP, "openphish_snap", 1))

    capped = _dedup_cap(parts, holdout)
    train = _balance_split(capped, "train", MAX_TRAIN_PER_CLASS)
    val = _balance_split(capped, "val", MAX_VAL_PER_CLASS)
    test = [r for r in capped if r["split"] == "test"]
    # Keep all test rows (held-out beds). Do not cap.
    out_rows = train + val + test

    out_path = paths.run_subdir("data") / "url_splits.jsonl"
    write_jsonl(out_path, out_rows)

    def _stats(rows: list[dict]) -> dict:
        c = Counter((r["split"], r["label"], r["source"]) for r in rows)
        split_domains = defaultdict(set)
        split_n = Counter()
        split_label = Counter()
        for r in rows:
            split_domains[r["split"]].add(r["domain"])
            split_n[r["split"]] += 1
            split_label[(r["split"], r["label"])] += 1
        return {
            "n": dict(split_n),
            "n_domains": {k: len(v) for k, v in split_domains.items()},
            "n_label": {f"{s}_y{y}": n for (s, y), n in sorted(split_label.items())},
            "sources": {f"{s}|{src}|y{y}": n for (s, y, src), n in sorted(c.items())},
        }

    leak = (
        split_domains_overlap(train, val)
        | split_domains_overlap(train, test)
        | split_domains_overlap(val, test)
    )
    card = {
        "seed": SEED,
        "max_urls_per_domain_trainval": MAX_URLS_PER_DOMAIN,
        "holdout_domains": len(holdout),
        "holdout_reasons": dict(Counter(holdout.values())),
        "stats": _stats(out_rows),
        "domain_leakage": sorted(leak),
        "path": str(out_path),
    }
    (paths.run_subdir("data") / "url_dataset_card.json").write_text(json.dumps(card, indent=2) + "\n")
    return card


def split_domains_overlap(a: list[dict], b: list[dict]) -> set[str]:
    return {r["domain"] for r in a} & {r["domain"] for r in b}


def build_page_dataset() -> dict:
    holdout = _load_holdout_domains()
    webs = json.loads(paths.WEBS_JSON.read_text(encoding="utf-8"))
    rows: list[dict] = []
    for item in webs:
        html = item.get("text") or ""
        label = int(item.get("label", 0))
        # webs.json has HTML only — synthesise a stable id from the HTML hash.
        digest = hashlib.sha256(html.encode("utf-8", errors="replace")).hexdigest()[:16]
        text = page_model_text(html)
        # Recover a host from form action or title is unreliable; use digest as domain
        # *only* when we cannot parse a URL. Prefer any http URL inside the HTML.
        domain, url = _guess_url_from_html(html, digest)
        rec = {
            "url": url,
            "raw_url": url,
            "text": text,
            "domain": domain,
            "label": label,
            "source": "ealvaradob_webs",
            "kind": "page",
            "html_bytes": len(html.encode("utf-8", errors="replace")),
        }
        rec["split"] = _assign_split(domain, holdout)
        rec["holdout_reason"] = holdout.get(domain, "")
        rows.append(rec)

    # Cached page texts (Tranco) — extra benign pages, domain-split.
    if paths.PAGE_TEXTS_CACHE.is_file():
        cache = json.loads(paths.PAGE_TEXTS_CACHE.read_text(encoding="utf-8"))
        if isinstance(cache, dict):
            for url, body in cache.items():
                rec = _row(url, 0, "page_texts_cache", "page", extra={"text": page_model_text(str(body))})
                if rec:
                    rec["split"] = _assign_split(rec["domain"], holdout)
                    rec["holdout_reason"] = holdout.get(rec["domain"], "")
                    rows.append(rec)

    seen: set[tuple[str, str]] = set()
    uniq: list[dict] = []
    for rec in rows:
        key = (rec["domain"], rec["text"][:200])
        if key in seen:
            continue
        seen.add(key)
        uniq.append(rec)

    out_path = paths.run_subdir("data") / "page_splits.jsonl"
    write_jsonl(out_path, uniq)
    split_domains = defaultdict(set)
    split_n = Counter()
    split_label = Counter()
    for r in uniq:
        split_domains[r["split"]].add(r["domain"])
        split_n[r["split"]] += 1
        split_label[(r["split"], r["label"])] += 1
    train_d = split_domains["train"]
    val_d = split_domains["val"]
    test_d = split_domains["test"]
    card = {
        "n": dict(split_n),
        "n_domains": {k: len(v) for k, v in split_domains.items()},
        "n_label": {f"{s}_y{y}": n for (s, y), n in sorted(split_label.items())},
        "domain_leakage": sorted((train_d & val_d) | (train_d & test_d) | (val_d & test_d)),
        "path": str(out_path),
    }
    (paths.run_subdir("data") / "page_dataset_card.json").write_text(json.dumps(card, indent=2) + "\n")
    return card


def _guess_url_from_html(html: str, digest: str) -> tuple[str, str]:
    import re

    m = re.search(r"https?://[^\s\"'<>]+", html or "", re.I)
    if m:
        url = canonicalize_url(m.group(0))
        d = registered_domain(url) or digest
        return d, url or f"https://unknown.invalid/{digest}"
    return digest, f"https://unknown.invalid/{digest}"


def main() -> int:
    missing = []
    from .fetch_feeds import ensure_local_corpora

    missing = ensure_local_corpora()
    if missing:
        print("MISSING:", file=sys.stderr)
        for row in missing:
            print(f"  - {row}", file=sys.stderr)
        return 2
    url_card = build_url_dataset()
    page_card = build_page_dataset()
    print(json.dumps({"url": url_card, "page": page_card}, indent=2))
    if url_card["domain_leakage"] or page_card["domain_leakage"]:
        print("ERROR: domain leakage between splits", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
