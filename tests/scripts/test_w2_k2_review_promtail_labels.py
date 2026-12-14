"""P1-5: labelled services emit ai.swg.logs via json-file logging; Promtail drops unlabeled lines."""

from __future__ import annotations

import re
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[2]


def _extract_ai_swg_logs(line: str) -> str | None:
    """Pure stand-in for the Promtail pipeline: read attrs.ai.swg.logs from a docker JSON line."""
    import json

    try:
        doc = json.loads(line)
    except json.JSONDecodeError:
        return None
    attrs = doc.get("attrs") or {}
    val = attrs.get("ai.swg.logs")
    return val if val else None


def test_promtail_pipeline_drops_lines_without_ai_swg_logs_attr():
    cfg = yaml.safe_load((ROOT / "config/promtail/promtail-config.yaml").read_text(encoding="utf-8"))
    stages = []
    for job in cfg.get("scrape_configs") or []:
        stages.extend(job.get("pipeline_stages") or [])
    text = (ROOT / "config/promtail/promtail-config.yaml").read_text(encoding="utf-8")
    assert "ai.swg.logs" in text or "ai_swg_logs" in text
    assert "drop" in text
    assert any(isinstance(s, dict) and "drop" in s for s in stages) or "drop:" in text
    # Must not keep unlabeled lines.
    assert "docker_sd_configs" not in text
    # Sample lines: without attr → drop; with attr → keep prior service label value.
    bare = '{"log":"hello","stream":"stdout","time":"2026-01-01T00:00:00Z"}'
    labelled = (
        '{"log":"hello","stream":"stdout","attrs":{"ai.swg.logs":"swg-sidecar"},'
        '"time":"2026-01-01T00:00:00Z"}'
    )
    assert _extract_ai_swg_logs(bare) is None
    assert _extract_ai_swg_logs(labelled) == "swg-sidecar"


def test_compose_labelled_services_have_json_file_logging_labels():
    text = (ROOT / "docker-compose.yml").read_text(encoding="utf-8")
    # YAML anchor for logging options
    assert "x-amastan-logging" in text or "&amastan-logging" in text or "labels: \"ai.swg.logs\"" in text
    # Every service with ai.swg.logs label must reference logging with json-file + labels option.
    for m in re.finditer(
        r"(?m)^  ([a-zA-Z0-9_-]+):\n((?:    .*\n|\n)*?)(?=^  [a-zA-Z0-9_-]+:|\Z)",
        text,
    ):
        name, block = m.group(1), m.group(2)
        if "ai.swg.logs" not in block:
            continue
        if name in ("networks", "volumes", "x-amastan-logging"):
            continue
        assert "logging:" in block or "*amastan-logging" in block or "<<:" in block, (
            f"service {name} has ai.swg.logs but no logging: json-file labels option"
        )


def _compose_files() -> list[Path]:
    found = sorted(set(ROOT.glob("docker-compose*.yml")) | set((ROOT / "compose").rglob("*.yml")))
    assert len(found) > 5, found
    return found


class _ComposeLoader(yaml.SafeLoader):
    """Compose files use !override / !reset tags; load them as plain nodes."""


_ComposeLoader.add_multi_constructor(
    "!",
    lambda loader, _suffix, node: (
        loader.construct_mapping(node)
        if isinstance(node, yaml.MappingNode)
        else loader.construct_sequence(node)
        if isinstance(node, yaml.SequenceNode)
        else loader.construct_scalar(node)
    ),
)


@pytest.mark.parametrize("compose_file", _compose_files(), ids=lambda p: str(p.relative_to(ROOT)))
def test_every_labelled_service_in_every_compose_file_has_the_logging_option(compose_file: Path):
    """Re-review P2: the HA data overlay labelled its services without the logging option, so
    Promtail (which now drops every line without the label attribute) would have lost them.
    Every compose file counts, overlays and archived layouts included: the lab deploy uses them."""
    doc = yaml.load(compose_file.read_text(encoding="utf-8"), Loader=_ComposeLoader) or {}
    missing = []
    for name, svc in (doc.get("services") or {}).items():
        if not isinstance(svc, dict) or "ai.swg.logs" not in str(svc.get("labels", "")):
            continue
        logging_cfg = svc.get("logging") or {}
        if logging_cfg.get("driver") != "json-file" or "ai.swg.logs" not in str(
            (logging_cfg.get("options") or {}).get("labels", "")
        ):
            missing.append(name)
    assert not missing, f"{compose_file.name}: labelled without json-file logging labels: {missing}"
