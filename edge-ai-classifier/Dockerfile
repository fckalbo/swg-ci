# CUDA runtime for edge DLP / vision inference (no --privileged; GPU via nvidia-container-toolkit).
FROM nvidia/cuda:12.4.1-runtime-ubuntu22.04

ENV DEBIAN_FRONTEND=noninteractive \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1

RUN apt-get update && apt-get install -y --no-install-recommends \
    python3 python3-pip python3-venv curl ca-certificates \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app
COPY requirements.txt .
RUN python3 -m pip install --upgrade pip \
    && python3 -m pip install -r requirements.txt

COPY main.py .

RUN mkdir -p /run/ai-swg/spool /models

EXPOSE 8080
USER root
CMD ["python3", "main.py"]
