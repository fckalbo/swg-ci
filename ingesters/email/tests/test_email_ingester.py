"""Unit tests for email ingester dedupe and URL extraction."""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from dedupe import dedupe_hash_from_eml
from processor import _queued_marker, extract_urls_from_eml
from settings import ENQUEUED_SUFFIX


def test_queued_marker_suffix() -> None:
    path = Path("/data/eml-inbox/lab-1.eml")
    assert _queued_marker(path).name == f"lab-1.eml{ENQUEUED_SUFFIX}"


def test_dedupe_hash_requires_message_id() -> None:
    raw = b"From: a@b.com\nSubject: hi\n\nhttps://example.com\n"
    assert dedupe_hash_from_eml(raw) is None


def test_dedupe_hash_stable_for_message_id_and_date() -> None:
    raw = b"""From: a@b.com
Message-ID: <abc@example.com>
Date: Tue, 2 Jan 2024 10:00:00 +0000
Subject: hi

body
"""
    h1 = dedupe_hash_from_eml(raw)
    h2 = dedupe_hash_from_eml(raw + b" ")
    assert h1 is not None
    assert h1 == h2


def test_extract_urls_from_plain_eml() -> None:
    raw = b"Visit https://example.com/path and http://test.local/x\n"
    urls = extract_urls_from_eml(raw)
    assert urls == ["https://example.com/path", "http://test.local/x"]
