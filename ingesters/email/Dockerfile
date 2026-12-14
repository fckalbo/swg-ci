FROM python:3.12-slim
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY *.py ./
ENV EMAIL_EML_WATCH_DIR=/data/eml-inbox
ENV EMAIL_DELIVERY_DIR=/data/eml-outbox
VOLUME /data/eml-inbox
VOLUME /data/eml-outbox
CMD ["python", "main.py"]
