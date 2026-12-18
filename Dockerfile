FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    HONEYPOT_CONFIG=/app/config/endpoints.yaml \
    HONEYPOT_DB=/app/data/honeypot.db

WORKDIR /app

COPY pyproject.toml README.md ./
COPY honeypot ./honeypot
COPY scripts ./scripts

RUN pip install --no-cache-dir --upgrade pip \
    && pip install --no-cache-dir -e . \
    && mkdir -p /app/data

COPY dashboard ./dashboard
COPY config ./config

EXPOSE 8000 8501

CMD ["uvicorn", "honeypot.server:app", "--host", "0.0.0.0", "--port", "8000", "--no-server-header"]
