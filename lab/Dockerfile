# Disposable experiment, not a production image.
FROM python:3.12-slim-bookworm
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
RUN apt-get update && apt-get install -y --no-install-recommends build-essential \
    && rm -rf /var/lib/apt/lists/*
COPY requirements.in /tmp/requirements.in
RUN python -m pip install --no-cache-dir -r /tmp/requirements.in \
    && python -m pip check
WORKDIR /candidate
