# Goblin control — run on the Goblin VM only. Host publish must use GOBLIN_BIND_IP.
FROM python:3.12-slim-bookworm

WORKDIR /app
COPY requirements.txt /app/requirements.txt
RUN pip install --no-cache-dir -r /app/requirements.txt

COPY control /app/control
COPY catalog /app/catalog

ENV PYTHONUNBUFFERED=1
ENV PYTHONPATH=/app
ENV GOBLIN_IN_CONTAINER=1
ENV GOBLIN_CATALOG_PATH=/app/catalog/images.json
ENV GOBLIN_DB_PATH=/var/lib/goblin/sessions.db

# docker.sock is mounted on this control container only — never into a session.
CMD ["python", "-m", "control"]
