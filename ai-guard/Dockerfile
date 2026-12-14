# Build from the repo root: docker build -f ai-guard/Dockerfile -t amastan/ai-guard:dev .
FROM python:3.11-slim@sha256:ae952e0a57138a4317b9b61caaa19a8217c2f356803f8d7e63aad08769950937

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PYTHONPATH=/app:/app/shared

WORKDIR /app

COPY ai-guard/requirements.txt /tmp/requirements.txt
RUN pip install --no-cache-dir --require-hashes -r /tmp/requirements.txt && rm -f /tmp/requirements.txt

COPY ai-guard/ai_guard /app/ai_guard
COPY sidecar/app/dlp/patterns.py /app/shared/dlp_patterns.py
COPY config/ai-guard /config/ai-guard

# The unix-socket directory is a named volume shared read-only with Envoy. An empty named volume
# takes this owner on first use: uid 10004 (guard) : gid 101 (Envoy's runtime gid, spike Q6).
RUN mkdir -p /run/ai-guard && chown 10004:101 /run/ai-guard && chmod 0750 /run/ai-guard

USER 10004

HEALTHCHECK --interval=15s --timeout=5s --start-period=20s --retries=3 \
  CMD ["python", "-m", "ai_guard", "--healthcheck"]

CMD ["python", "-m", "ai_guard"]
