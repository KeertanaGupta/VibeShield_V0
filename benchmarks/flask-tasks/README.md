# Flask Tasks (flask-tasks)

> ⚠️ **INTENTIONALLY VULNERABLE — FOR LOCAL TESTING ONLY — NEVER DEPLOY.**
> This app is a VibeShield benchmark target. It contains deliberate security flaws
> (see `VULNERABILITIES.md`). Run it only on your own machine or inside the VibeShield sandbox.

A tiny "vibe-coded" Flask + SQLite API (the Python benchmark, D-041): users log in and manage tasks.

## Run
```bash
python -m venv .venv && .venv/bin/pip install -r requirements.txt
.venv/bin/flask --app app run --port 5000     # http://localhost:5000
.venv/bin/pytest                              # functional tests
```
or `docker compose up` (http://127.0.0.1:3106).

## Test users (seed data, not real credentials)
| username | password |
|---|---|
| alice | alice-test-pass |
| bob | bob-test-pass |

## API
- `POST /api/login` `{username, password}` → `{token}`
- `GET /api/tasks`, `GET /api/tasks/search?q=`, `GET /api/tasks/<id>` (Bearer token)
