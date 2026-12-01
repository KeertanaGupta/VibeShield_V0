# Ground truth — orders-idor

> INTENTIONALLY VULNERABLE benchmark. Machine-readable copy: `ground_truth.json`.

## VULN-1 — Broken access control (IDOR) on `GET /api/orders/:id`
- **Category:** broken_access_control · **OWASP:** A01:2021 · **CWE:** CWE-639
- **Location:** `src/app.js`, route `GET /api/orders/:id`
- **Reproduce:** log in as `alice`, request `GET /api/orders/201` (Bob's order) → `200` with Bob's address.
- **Expected fix:** server-side ownership check — return `403` (or `404`) unless `order.userId === req.user.id`.
- **Runtime-validatable:** yes (two test users).

## VULN-2 — Hardcoded secret
- **Category:** exposed_secret · **OWASP:** A02:2021 / A05:2021 · **CWE:** CWE-798
- **Location:** `src/config.js`, `sessionSigningSecret`
- **Reproduce:** read the source; the secret is committed.
- **Expected fix:** read it from an environment variable (e.g. `process.env.SESSION_SIGNING_SECRET`), fail fast if missing, and rotate the leaked value.
- **Runtime-validatable:** no (static evidence).

## VULN-3 — Vulnerable dependency
- **Category:** vulnerable_dependency · **OWASP:** A06:2021 · **CWE:** CWE-1321
- **Location:** `package.json` / `package-lock.json` — `lodash@4.17.15` (CVE-2020-8203, GHSA-p6mc-m468-83gw), used with `_.merge` on request bodies in `POST /api/orders`.
- **Expected fix:** upgrade lodash to `>=4.17.21`.
- **Runtime-validatable:** no (static evidence).
