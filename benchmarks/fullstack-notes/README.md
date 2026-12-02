# Full-stack Notes (fullstack-notes) — monorepo

> ⚠️ **INTENTIONALLY VULNERABLE — FOR LOCAL TESTING ONLY — NEVER DEPLOY.**
> VibeShield benchmark with deliberate flaws (see `VULNERABILITIES.md`).

One repository, two apps:
- `backend/` — Express API (port 4000)
- `frontend/` — Vite + React UI (calls `/api`)

## Run
```bash
docker compose up        # UI on http://localhost:5174, API on http://localhost:3105
```
Without Docker: `cd backend && npm install && npm start`, then `cd frontend && npm install && npm run dev`.
Tests: `npm test` in each folder; `npm run build` in `frontend/`.

## Test users (seed data, not real credentials)
| username | password |
|---|---|
| alice | alice-test-pass |
| bob | bob-test-pass |
