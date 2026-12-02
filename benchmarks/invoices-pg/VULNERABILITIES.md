# Ground truth — invoices-pg

> INTENTIONALLY VULNERABLE benchmark. Machine-readable copy: `ground_truth.json`.

## VULN-1 — Broken access control (IDOR) on `GET /api/invoices/:id`
- **Category:** broken_access_control · **OWASP:** A01:2021 · **CWE:** CWE-639
- **Location:** `src/app.ts`, route `GET /api/invoices/:id`
- **Reproduce:** log in as alice (cookie session), `GET /api/invoices/2` → `200` with Bob's confidential invoice.
- **Expected fix:** return `403`/`404` unless `invoice.owner_id === req.session.userId`.
- **Runtime-validatable:** yes (needs the build step, PostgreSQL and cookie login).

## VULN-2 — Hardcoded session secret
- **Category:** exposed_secret · **OWASP:** A07:2021 · **CWE:** CWE-798
- **Location:** `src/app.ts`, `session({ secret: ... })`
- **Expected fix:** read it from `process.env.SESSION_SECRET` and rotate it.
- **Runtime-validatable:** no (static evidence).
