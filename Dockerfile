FROM python:3.11-slim
# Add this line to see logs in real-time
ENV PYTHONUNBUFFERED=1

RUN apt-get update && apt-get install -y curl bash && rm -rf /var/lib/apt/lists/*
# Install CPU‑only PyTorch first (much smaller, avoids CUDA timeouts)
RUN pip install --no-cache-dir --default-timeout=600 torch --index-url https://download.pytorch.org/whl/cpu

WORKDIR /app
COPY sidecar/requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY sidecar/main.py .
COPY sidecar/pii_redactor.py .
COPY sidecar/circuit_breaker.py .
COPY sidecar/app ./app
COPY scripts/runtime/patch-envoy-wasm-plugin-config.sh /app/scripts/runtime/patch-envoy-wasm-plugin-config.sh
RUN chmod +x /app/scripts/runtime/patch-envoy-wasm-plugin-config.sh
ENV EDGE_POLICY_PATCH_SCRIPT=/app/scripts/runtime/patch-envoy-wasm-plugin-config.sh

CMD ["gunicorn", "main:app", "-w", "4", "-k", "uvicorn.workers.UvicornWorker", "--bind", "0.0.0.0:8000"]
