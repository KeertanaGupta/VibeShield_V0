# VibeShield sandbox base image (D-041): the runtime every target app is built and run in.
# Official images only: Python 3.12 (slim) + Node.js 24 copied from the official node image.
# Contains no credentials; containers from it run as uid 1000 with the locked-down spec.
FROM node:24-slim AS node

FROM python:3.12-slim
COPY --from=node /usr/local/bin/node /usr/local/bin/node
COPY --from=node /usr/local/lib/node_modules /usr/local/lib/node_modules
RUN ln -s /usr/local/lib/node_modules/npm/bin/npm-cli.js /usr/local/bin/npm \
    && ln -s /usr/local/lib/node_modules/npm/bin/npx-cli.js /usr/local/bin/npx \
    && node --version && npm --version && python --version \
    && pip install --no-cache-dir --upgrade pip \
    && useradd --create-home --uid 1000 app \
    && mkdir -p /app && chown app:app /app
# Offline stand-in for Ollama, started next to apps that use the "ollama" service (D-043).
COPY ollama_stub.py /opt/vibeshield/ollama_stub.py
ENV PIP_DISABLE_PIP_VERSION_CHECK=1 PYTHONDONTWRITEBYTECODE=1
WORKDIR /app
