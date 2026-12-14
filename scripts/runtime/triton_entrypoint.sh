#!/bin/sh
# Start Triton and load models when using --model-control-mode=explicit.
set -eu

"$@" &
TRITON_PID=$!

ready=0
for _ in $(seq 1 90); do
  if curl -sf "http://127.0.0.1:8000/v2/health/ready" >/dev/null 2>&1; then
    ready=1
    break
  fi
  sleep 2
done

if [ "$ready" -ne 1 ]; then
  echo "Triton health/ready timeout" >&2
  kill "$TRITON_PID" 2>/dev/null || true
  wait "$TRITON_PID" 2>/dev/null || true
  exit 1
fi

for model in edge_ai heavy_ai; do
  if curl -sf -X POST "http://127.0.0.1:8000/v2/repository/models/${model}/load" >/dev/null; then
    echo "Loaded Triton model: ${model}"
  else
    echo "WARN: failed to load Triton model: ${model}" >&2
  fi
done

wait "$TRITON_PID"
