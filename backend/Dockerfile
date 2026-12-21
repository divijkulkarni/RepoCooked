FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1

# System deps + curl/ca-certificates for downloading Gitleaks binary cleanly
RUN apt-get update && apt-get install -y --no-install-recommends \
      ca-certificates curl git nodejs npm \
    && rm -rf /var/lib/apt/lists/*

# Install Gitleaks (pinned release)
ARG GITLEAKS_VERSION=8.24.2
RUN curl -fsSL "https://github.com/gitleaks/gitleaks/releases/download/v${GITLEAKS_VERSION}/gitleaks_${GITLEAKS_VERSION}_linux_x64.tar.gz" \
    | tar -xz -C /usr/local/bin gitleaks \
    && chmod +x /usr/local/bin/gitleaks

# Run as non-root user
RUN useradd --create-home --shell /bin/bash codeguard

WORKDIR /app

COPY backend/requirements.txt backend/requirements-analyzers.txt /app/
RUN pip install --no-cache-dir -r requirements.txt -r requirements-analyzers.txt

COPY backend /app
COPY sample-repositories /app/sample-repositories

RUN mkdir /ipc && touch /ipc/.init && chown -R codeguard:codeguard /app /ipc
USER codeguard

EXPOSE 8000

CMD ["sh", "-c", "alembic upgrade head && uvicorn app.main:app --host 0.0.0.0 --port ${PORT:-8000}"]
