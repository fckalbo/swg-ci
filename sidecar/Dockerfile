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
COPY sidecar/dlp_worker_main.py .
COPY sidecar/dlp_engine_main.py .
COPY sidecar/mail_engine_main.py .
COPY sidecar/posture_worker_main.py .
COPY sidecar/siem_exporter_main.py .
COPY sidecar/gunicorn_conf.py .
COPY sidecar/pii_redactor.py .
COPY sidecar/circuit_breaker.py .
COPY sidecar/app ./app
# ME-4: the mail engine runs the email-ingester pipeline (one source of truth: ingesters/email).
COPY ingesters/email/*.py /app/email_ingest/
COPY config/ai-guard /config/ai-guard
COPY config/notifications /config/notifications
COPY config/identity-saas-allow.txt /config/identity-saas-allow.txt
COPY config/modules/registry.yaml /config/modules/registry.yaml
COPY scripts/runtime/patch-envoy-wasm-plugin-config.sh /app/scripts/runtime/patch-envoy-wasm-plugin-config.sh
RUN chmod +x /app/scripts/runtime/patch-envoy-wasm-plugin-config.sh
ENV EDGE_POLICY_PATCH_SCRIPT=/app/scripts/runtime/patch-envoy-wasm-plugin-config.sh
ENV PROMETHEUS_MULTIPROC_DIR=/tmp/prom-multiproc
# LABA-04 / LABA-03: session leases and last good Health / bell copies shared by this container's
# workers (sidecar/app/stale_read.py; created 0700 by the sidecar user, refused if not private).
ENV SWG_STALE_READ_DIR=/tmp/swg-console-stale
ENV HF_HOME=/var/cache/sidecar
ENV TRANSFORMERS_CACHE=/var/cache/sidecar
ENV XDG_CACHE_HOME=/var/cache/sidecar
# W2-K2 / F-066: non-root (uid 10005). Named-volume mount points are created here so a
# fresh volume inherits this ownership (Docker copies from the image); upgrades are
# fixed by stack-prepare (prep_nonroot_volume_ownership). W2-PF3: every named volume a
# process of this image writes (sidecar, Community mail engine / e-mail ingester, SaaS
# posture worker), else a new volume is root's and the worker cannot write it.
# W2-PF10: /data/report-artifacts and /data/audit-bundles (Reports "Run now", audit evidence).
# W6F LABA-12 round 3: /data/license (0700) holds the licence token copy and the licence clock copy.
# Hunt P2: /var/lib/swg-siem-queue (SIEM events held while the SIEM is down; survives updates).
RUN mkdir -p /tmp/prom-multiproc /var/cache/sidecar /etc/envoy/policy /var/lib/swg-backups \
      /data/eml-inbox /data/eml-outbox /var/lib/ai-swg/quarantine /var/lib/ai-swg/email-archive \
      /var/lib/ai-swg/email-dead-letter /var/lib/swg/mail-engine /var/lib/swg/saas-posture-vault \
      /data/report-artifacts /data/audit-bundles /data/license /var/lib/swg-siem-queue \
    && chmod 1777 /tmp/prom-multiproc && chmod 0700 /data/license \
    && chown -R 10005:10005 /var/cache/sidecar /etc/envoy/policy /var/lib/swg-backups \
      /data/eml-inbox /data/eml-outbox /var/lib/ai-swg/quarantine /var/lib/ai-swg/email-archive \
      /var/lib/ai-swg/email-dead-letter /var/lib/swg/mail-engine /var/lib/swg/saas-posture-vault \
      /data/report-artifacts /data/audit-bundles /data/license /var/lib/swg-siem-queue
USER 10005
CMD ["gunicorn", "-c", "gunicorn_conf.py", "main:app", "-w", "4", "-k", "uvicorn.workers.UvicornWorker", "--bind", "0.0.0.0:8000"]
