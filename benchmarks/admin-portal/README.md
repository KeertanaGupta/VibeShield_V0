# Admin Portal (admin-portal)

> ⚠️ **INTENTIONALLY VULNERABLE — FOR LOCAL TESTING ONLY — NEVER DEPLOY.**
> This app is a VibeShield benchmark target with deliberate flaws (see `VULNERABILITIES.md`).

A small admin API with user and admin roles.

## Run
```bash
npm install
npm start            # http://localhost:3000
npm test
```
or `docker compose up`.

## Test users (seed data, not real credentials)
| username | password | role |
|---|---|---|
| admin | admin-test-pass | admin |
| alice | alice-test-pass | user |
| bob | bob-test-pass | user |
