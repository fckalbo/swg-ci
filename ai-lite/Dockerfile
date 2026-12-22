# Amastan ai-lite — ONNX Runtime stand-in for Triton HTTP v2 (CPU).
# Weights are NOT baked in: mount AI_LITE_WEIGHTS (default /models) at runtime.
FROM python:3.11-slim-bookworm

RUN apt-get update && apt-get install -y --no-install-recommends curl \
  && rm -rf /var/lib/apt/lists/*

WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY app ./app

# MALLOC_ARENA_MAX=2 (W6F AI-WEIGHTS R3b): fewer glibc arenas keep the fp32 page model's peak down.
ENV AI_LITE_WEIGHTS=/models \
    AI_LITE_ORT_THREADS=4 \
    AI_LITE_MAX_LENGTH=128 \
    MALLOC_ARENA_MAX=2

EXPOSE 8000
HEALTHCHECK --interval=20s --timeout=5s --start-period=60s --retries=5 \
  CMD curl -sf http://127.0.0.1:8000/v2/health/ready \
   && curl -sf http://127.0.0.1:8000/v2/models/edge_ai/ready \
   && curl -sf http://127.0.0.1:8000/v2/models/heavy_ai/ready

CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000", "--workers", "1"]
