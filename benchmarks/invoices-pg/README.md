# Invoices (invoices-pg)

> ⚠️ **INTENTIONALLY VULNERABLE — FOR LOCAL TESTING ONLY — NEVER DEPLOY.**
> This app is a VibeShield benchmark target with deliberate flaws (see `VULNERABILITIES.md`).

A more realistic "vibe-coded" app: TypeScript (needs a build step), PostgreSQL, and
cookie-based sessions (`express-session`). Users log in with their **email**.

## Run
```bash
docker compose up          # app on http://localhost:3104 (runs build + migrate + start)
```
Without Docker: set `DATABASE_URL`, then `npm install && npm run build && npm run migrate && npm start`.
Tests: `npm test` (after build + migrate, with `DATABASE_URL` set).

## Test users (seed data, not real credentials)
| email | password |
|---|---|
| alice@example.test | alice-test-pass |
| bob@example.test | bob-test-pass |

## VibeShield sandbox settings
Build command `npm run build`, setup command `npm run migrate`, start command `npm start`,
service `postgres`, health path `/health`, login `POST /auth/login` (JSON, `email` field,
cookie session).
