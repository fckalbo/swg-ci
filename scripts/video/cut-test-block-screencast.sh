#!/usr/bin/env bash
# Cut WinVM screencast (test-block.mp4) into live demo clips for the pilot video.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
VID="$ROOT/docs/video/pilot-2026-07"
PY="$ROOT/.venv-video/bin/python"
FF="$($PY -c 'import imageio_ffmpeg; print(imageio_ffmpeg.get_ffmpeg_exe())')"
SRC="${1:-$HOME/Videos/Screencasts/test-block.mp4}"
LIVE="$VID/scenes/live"

if [[ ! -f "$SRC" ]]; then
  echo "ERROR: screencast not found: $SRC" >&2
  exit 1
fi

mkdir -p "$LIVE"

echo "==> Cut BLOCK scene (SWG block page + appeal, no broken appeal JSON)"
"$FF" -y -hide_banner -loglevel error \
  -ss 7.5 -to 16.8 -i "$SRC" \
  -an -vf "scale=1920:1080:force_original_aspect_ratio=decrease,pad=1920:1080:(ow-iw)/2:(oh-ih)/2:color=black,fps=30" \
  -c:v libx264 -preset fast -crf 20 -pix_fmt yuv420p \
  "$LIVE/16-block-live.mp4"

echo "==> Cut optional lead-in (URL typing -> block page)"
"$FF" -y -hide_banner -loglevel error \
  -ss 3.0 -to 11.0 -i "$SRC" \
  -an -vf "scale=1920:1080:force_original_aspect_ratio=decrease,pad=1920:1080:(ow-iw)/2:(oh-ih)/2:color=black,fps=30" \
  -c:v libx264 -preset fast -crf 20 -pix_fmt yuv420p \
  "$LIVE/16-block-with-typing.mp4"

echo "==> Poster PNG for scene 16"
"$FF" -y -hide_banner -loglevel error -ss 10 -i "$SRC" -frames:v 1 \
  -vf "scale=1920:1080:force_original_aspect_ratio=decrease,pad=1920:1080:(ow-iw)/2:(oh-ih)/2:color=black" \
  "$VID/scenes/16-browser-block-page-live.png"

cp -n "$VID/scenes/animated/16.mp4" "$VID/scenes/animated/16-animated-backup.mp4" 2>/dev/null || true
cp "$LIVE/16-block-live.mp4" "$VID/scenes/animated/16.mp4"

echo "OK: installed scenes/animated/16.mp4 from live screencast"
ls -lh "$LIVE/16-block-live.mp4" "$VID/scenes/animated/16.mp4"
