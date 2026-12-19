FROM python:3.11-slim@sha256:d53230baf257e695b3d3096b8bfe47bb24ebde171eb74b9d3c5164cf017849cf

WORKDIR /app

ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PYTHONPATH=/app

COPY pyproject.toml README.md ./
RUN pip install --no-cache-dir ".[telemetry]"
COPY telemetry/ ./telemetry/

WORKDIR /app/telemetry

CMD ["python", "worker.py"]
