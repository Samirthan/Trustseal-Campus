FROM python:3.13-slim

ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY trustseal ./trustseal
COPY web ./web

# Run as an unprivileged user
RUN useradd --create-home appuser && mkdir /data && chown appuser /data
USER appuser
ENV TRUSTSEAL_DATA_DIR=/data

# Cloud Run supplies $PORT. Set TRUSTSEAL_API_KEY via Secret Manager, never in the image.
CMD ["sh", "-c", "uvicorn trustseal.api:create_app --factory --host 0.0.0.0 --port ${PORT:-8080}"]
