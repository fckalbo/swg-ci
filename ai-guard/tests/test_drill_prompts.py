"""The leak drill's payloads (config/ai-guard/drill-prompts.yaml) are each caught with their reason."""
import json

import pytest
import yaml

from _support import REPO, meta
from test_pipeline import run

DRILL = yaml.safe_load((REPO / "config/ai-guard/drill-prompts.yaml").read_text(encoding="utf-8"))
CARD_TEXT = next(p["text"] for p in DRILL["payloads"] if p["id"] == "card")


@pytest.mark.parametrize("payload", DRILL["payloads"], ids=lambda p: p["id"])
def test_every_drill_payload_is_caught_with_its_reason(payload):
    o = run(meta(), json.dumps({"messages": [{"role": "user", "content": payload["text"]}]}).encode())
    assert (o.decision.action, o.decision.reason) == (("block", payload["reason"]) if payload["reason"] else ("allow", None))


def test_the_raw_card_is_caught():
    o = run(meta(content_type="application/octet-stream"), CARD_TEXT.encode())
    assert o.decision.reason == "card_number"
