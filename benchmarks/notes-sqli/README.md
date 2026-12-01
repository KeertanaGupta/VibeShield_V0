# QuickNotes (notes-sqli)

> ⚠️ **INTENTIONALLY VULNERABLE — FOR LOCAL TESTING ONLY — NEVER DEPLOY.**
> This app is a VibeShield benchmark target with deliberate flaws (see `VULNERABILITIES.md`).

A minimal notes API using Node's built-in `node:sqlite` (Node ≥ 22.13).

## Run
```bash
npm install
npm start            # http://localhost:3000
npm test
```
or `docker compose up`.

## Test users (seed data, not real credentials)
| username | password |
|---|---|
| alice | alice-test-pass |
| bob | bob-test-pass |
