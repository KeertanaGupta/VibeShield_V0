# VibeShield

VibeShield is an agentic security platform for vibe-coded web applications that **you own or are authorized to test**.
It runs one controlled, closed loop and keeps evidence for every step:

```
Repository → Mapping → Detection → Investigation → Validation (Docker sandbox)
          → Remediation → Testing → Verification → Human Review → GitHub PR
```

**Stack:**
- Next.js, TypeScript and Tailwind for the frontend
- Django and DRF for the API
- Celery with Redis for background jobs
- PostgreSQL with pgvector for the database and embeddings
- Docker for the sandbox
- Semgrep, gitleaks and osv-scanner for static analysis
- A provider-agnostic LLM Gateway for the AI

The design is in [docs/architecture.md](docs/architecture.md), the decisions are in [docs/decisions.md](docs/decisions.md) and the current status is in [docs/progress.md](docs/progress.md).

## Prerequisites
- Docker Desktop, running
- Optional: Node 24 and Python 3.12 on the host, for editor tooling. Everything runs in containers.

## First-time setup
```powershell
Copy-Item .env.example .env
```
Edit `.env` and set `DJANGO_SECRET_KEY` and `POSTGRES_PASSWORD` to long random values. **Never commit `.env`.**

## Run
```powershell
docker compose up -d --build
```
- Dashboard: http://localhost:3000
- API health: http://localhost:8000/api/health/
- Django admin: http://localhost:8000/admin/

Migrations run automatically when `backend` starts. To create an admin user:
```powershell
docker compose exec backend python manage.py createsuperuser
```

Check that a worker consumes each of the 6 Celery queues:
```powershell
docker compose exec backend python manage.py check_queues
```

Stop the stack:
```powershell
docker compose down
```

## Tests and linters
```powershell
docker compose exec backend pytest
```
```powershell
docker compose exec backend ruff check .
```
```powershell
docker compose exec frontend npm run lint
```
```powershell
docker compose exec frontend npx tsc --noEmit
```

Tests use the mock LLM and the fake embedder, so they never call a real model.

## Repository layout
```
backend/     Django project (vibeshield/) + 8 apps: projects, scans, agents, findings,
             tools, sandbox, remediation, integrations
frontend/    Next.js dashboard
benchmarks/  intentionally vulnerable test apps (local only, never deploy)
sandbox/     sandbox images/config for running target apps
docs/        architecture, decisions, progress
```
