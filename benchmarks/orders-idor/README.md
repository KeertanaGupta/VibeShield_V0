# ShopLite Orders (orders-idor)

> ⚠️ **INTENTIONALLY VULNERABLE — FOR LOCAL TESTING ONLY — NEVER DEPLOY.**
> This app is a VibeShield benchmark target. It contains deliberate security flaws
> (see `VULNERABILITIES.md`). Run it only on your own machine or inside the VibeShield sandbox.

A tiny "vibe-coded" Express API: users log in and look at their orders.

## Run
```bash
npm install
npm start            # http://localhost:3000
npm test             # functional tests (node:test)
```
or `docker compose up`.

## Test users (seed data, not real credentials)
| username | password |
|---|---|
| alice | alice-test-pass |
| bob | bob-test-pass |

## API
- `POST /api/login` `{username, password}` → `{token}`
- `GET /api/me`, `GET /api/orders`, `GET /api/orders/:id`, `POST /api/orders` (Bearer token)
