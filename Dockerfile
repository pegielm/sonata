# syntax=docker/dockerfile:1
#
# sonata — single-container image: the FastAPI backend serving the pre-built React UI on one port.
#
#   docker build -t sonata .
#   docker run --rm -p 127.0.0.1:8000:8000 -v sonata-data:/data sonata      # -> http://127.0.0.1:8000
#   (or: docker compose up -d — see docker-compose.yml)
#
# WHAT WORKS IN THE CONTAINER
#   Only the OpenAI-compatible "own-loop" runtime works out of the box (DeepSeek, OpenAI, OpenRouter, Groq,
#   Gemini, a reachable Ollama, ...): add a connection in Settings and agents run inside this container,
#   with the tools installed below. The Claude, Copilot, Codex and Cursor runtimes drive vendor CLIs with
#   an interactive login — those CLIs are NOT in this image. To use one, extend the image, e.g.
#
#       FROM sonata
#       USER root
#       RUN apt-get update && apt-get install -y --no-install-recommends nodejs npm \
#        && npm install -g @anthropic-ai/claude-code && rm -rf /var/lib/apt/lists/*
#       USER sonata
#
#   and mount that CLI's credentials into /home/sonata. The same pattern adds pentest tooling (nmap,
#   sqlmap, ...) for the agents' shell tool.
#
# SECURITY
#   The entrypoint binds 0.0.0.0 INSIDE the container (required for port publishing), and a non-loopback
#   bind always turns API token auth on: pass -e SONATA_TOKEN=<secret> to choose the token, otherwise a
#   random one is generated on every start and the login URL is printed once in the container log
#   (`docker logs <container>`). Keep the published port on loopback (as above) unless you mean to expose
#   it — the API is equivalent to a shell in this container. See README, "Security model".

# ---- stage 1: build the UI ---------------------------------------------------------------------------
FROM node:22-slim AS ui
WORKDIR /ui
COPY frontend/package.json frontend/package-lock.json ./
RUN npm ci --no-audit --no-fund
COPY frontend/ ./
RUN npm run build

# ---- stage 2: runtime --------------------------------------------------------------------------------
FROM python:3.12-slim AS runtime

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1
# The built UI (read by app.main._ui_dir) and the single writable root: SQLite store, secret key file and
# app-owned workspaces. PENTEST_DB is spelled out so every component resolves the same directory.
ENV SONATA_UI_DIR=/opt/sonata/ui \
    SONATA_DATA_DIR=/data \
    PENTEST_DB=/data/app.db

# Minimal toolbox for the agents' shell / http tools. Extend in a derived image, not here.
RUN apt-get update \
 && apt-get install -y --no-install-recommends ca-certificates curl git \
 && rm -rf /var/lib/apt/lists/*

# Non-root runtime user; /data is the volume, /workspace the default cwd and a mount point for target source.
RUN groupadd --system --gid 10001 sonata \
 && useradd --system --uid 10001 --gid sonata --create-home --home-dir /home/sonata sonata \
 && mkdir -p /data /workspace /opt/sonata \
 && chown -R sonata:sonata /data /workspace

# Install the backend as a regular (non-editable) package; the source tree is not kept in the image.
COPY backend/pyproject.toml backend/requirements.txt /tmp/sonata/
COPY backend/app /tmp/sonata/app
RUN pip install /tmp/sonata && rm -rf /tmp/sonata

COPY --from=ui /ui/dist /opt/sonata/ui
COPY LICENSE NOTICE /opt/sonata/

USER sonata
WORKDIR /workspace
VOLUME ["/data"]
EXPOSE 8000

# GET /api/health is always open (no token needed) and cheap.
HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
  CMD ["python", "-c", "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/api/health', timeout=3)"]

ENTRYPOINT ["sonata", "--host", "0.0.0.0"]
CMD ["--port", "8000"]
