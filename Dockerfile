# AI PR Reviewer: one image with the web app AND the three scanners it shells out to.
# Build for linux/amd64 (Render and Railway run amd64):  docker build --platform linux/amd64 -t pr-reviewer .
FROM python:3.12-slim

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

# gitleaks is a single Go binary. Pinned version + SHA-256 from the project's official checksums file,
# so a tampered download fails the build instead of running inside our image.
ARG GITLEAKS_VERSION=8.30.1
ARG GITLEAKS_SHA256=551f6fc83ea457d62a0d98237cbad105af8d557003051f41f3e7ca7b3f2470eb
RUN apt-get update \
 && apt-get install -y --no-install-recommends curl ca-certificates \
 && curl -fsSL -o /tmp/gitleaks.tgz \
      "https://github.com/gitleaks/gitleaks/releases/download/v${GITLEAKS_VERSION}/gitleaks_${GITLEAKS_VERSION}_linux_x64.tar.gz" \
 && echo "${GITLEAKS_SHA256}  /tmp/gitleaks.tgz" | sha256sum -c - \
 && tar -xzf /tmp/gitleaks.tgz -C /usr/local/bin gitleaks \
 && rm /tmp/gitleaks.tgz \
 && apt-get purge -y --auto-remove curl \
 && rm -rf /var/lib/apt/lists/*

WORKDIR /app

# Bandit + Semgrep in their OWN venv: semgrep needs newer starlette/pydantic than FastAPI is pinned to here.
# Copying the requirements first lets Docker cache these slow layers until a requirements file changes.
COPY requirements-tools.txt .
RUN python -m venv /opt/tools && /opt/tools/bin/pip install -r requirements-tools.txt

COPY requirements.txt .
RUN pip install -r requirements.txt

# Only what runs. No .env, no keys, no tests (see .dockerignore).
COPY app ./app
COPY rules ./rules

# Never run as root: this container parses code written by strangers.
RUN useradd --create-home --uid 10001 reviewer && mkdir /data && chown reviewer /data
USER reviewer

# The scanners are found on PATH (no *_BIN variables needed). The tools venv goes LAST so that `python` and
# `pip` stay the app's own. Semgrep: no telemetry, no update check (the version check is a network call).
ENV PATH="${PATH}:/opt/tools/bin" \
    SEMGREP_SEND_METRICS=off \
    SEMGREP_ENABLE_VERSION_CHECK=0 \
    DB_PATH=/data/reviews.db \
    LOG_FORMAT=json

EXPOSE 8000
HEALTHCHECK --interval=30s --timeout=5s --start-period=20s \
  CMD python -c "import os,urllib.request as u; u.urlopen('http://127.0.0.1:%s/health' % os.getenv('PORT','8000'), timeout=4)"

# $PORT is set by Render/Railway. ONE worker on purpose: the per-PR lock that stops duplicate reviews
# lives in process memory. `exec` makes uvicorn PID 1 so it receives the stop signal and shuts down cleanly.
CMD ["sh", "-c", "exec uvicorn app.main:app --host 0.0.0.0 --port ${PORT:-8000} --workers 1"]
