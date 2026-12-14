#!/usr/bin/env bash
# Build executive-cut video with motion graphics + TTS narration.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
cd "$ROOT/docs/video/pilot-2026-07"
PY="$ROOT/.venv-video/bin/python"

echo "==> Generate animated scene clips"
"$PY" animate_executive_scenes.py

echo "==> Render executive cut (animated visuals + voice)"
rm -rf .render-work-v3/clips
"$PY" render_walkthrough.py \
  --brief video-brief-executive-cut.json \
  --output AI-SWG-Pilot-Walkthrough-executive-cut.mp4 \
  --srt AI-SWG-Pilot-Walkthrough-executive-cut.srt

ls -lh AI-SWG-Pilot-Walkthrough-executive-cut.mp4
