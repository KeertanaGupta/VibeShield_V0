# AI Workspace (ai-workspace)

> ⚠️ **INTENTIONALLY VULNERABLE — FOR LOCAL TESTING ONLY — NEVER DEPLOY.**
> This app is a VibeShield benchmark target. It contains deliberate security flaws
> (see `VULNERABILITIES.md`). Run it only on your own machine or inside the VibeShield sandbox.

A "vibe-coded" monorepo with **two Python backends, a React frontend and a local LLM** (D-043):

| Folder | What | Login |
|---|---|---|
| `web/` | Django: orders (SQLite) | Django session login with CSRF at `/accounts/login/` |
| `ai/` | FastAPI: prompt library that calls **Ollama** (checks it at startup) | `POST /token` (form) → `access_token` |
| `frontend/` | Vite + React | — |

## Run
```bash
cd web && python -m venv .venv && .venv/bin/pip install -r requirements.txt \
  && .venv/bin/python manage.py migrate && .venv/bin/python manage.py runserver 8001
cd ai && python -m venv .venv && .venv/bin/pip install -r requirements.txt \
  && .venv/bin/uvicorn main:app --port 8000        # needs Ollama on localhost:11434
cd frontend && npm install && npm run dev
```
Tests: `web/.venv/bin/python manage.py test` and `cd ai && .venv/bin/pytest`.
Or `docker compose up` (the `ai` service needs Ollama on the host).

## Test users (seed data, not real credentials)
| username | password |
|---|---|
| alice | alice-test-pass |
| bob | bob-test-pass |
