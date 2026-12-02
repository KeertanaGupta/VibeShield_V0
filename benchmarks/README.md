# VibeShield benchmark apps

> ⚠️ **Every app in this folder is INTENTIONALLY VULNERABLE.**
> They exist only to test and evaluate VibeShield. Run them locally (bound to 127.0.0.1) or in
> the VibeShield sandbox. **Never deploy them or expose them to a network.**

| App | Stack | Known vulnerabilities (ground truth) |
|---|---|---|
| [`orders-idor`](orders-idor/) | Express, in-memory | IDOR on `GET /api/orders/:id` (CWE-639) · hardcoded secret (CWE-798) · lodash 4.17.15 (CWE-1321) |
| [`notes-sqli`](notes-sqli/) | Express, `node:sqlite` | SQL injection in search (CWE-89) · forgeable session tokens (CWE-287) |
| [`admin-portal`](admin-portal/) | Express, in-memory | missing admin authorization (CWE-862) · committed SMTP password (CWE-798) |
| [`fullstack-notes`](fullstack-notes/) | **Monorepo**: Express backend + Vite/React frontend | IDOR in the API (CWE-639) · XSS in the React UI (CWE-79) |
| [`invoices-pg`](invoices-pg/) | TypeScript + PostgreSQL + cookie sessions | IDOR on `GET /api/invoices/:id` (CWE-639) · hardcoded session secret (CWE-798) |

Totals so far: 3 apps, 7 vulnerabilities, covering all five categories:
- broken access control: 2
- injection: 1
- exposed secrets: 2
- authentication weaknesses: 1
- vulnerable dependencies: 1

There is also 1 correctly protected control route, where a report would count as a false positive.

## Per-app files
- `README.md`: what the app is, how to run it, and its test users (seed data only).
- `VULNERABILITIES.md`: the human-readable ground truth (category, location, CWE, how to reproduce, expected fix).
- `ground_truth.json`: the machine-readable ground truth. Runtime vulnerabilities carry a `check` (log in as, request, and the vulnerable signal).
- `test/*.test.js`: functional tests using `node:test`. They must keep passing after a correct security fix.

## Run an app
```bash
cd orders-idor && npm install && npm start      # or: docker compose up
```

## Prove the ground truth (exploit oracle)
With an app running on port 3000:
```bash
node _tools/verify_exploits.mjs orders-idor/ground_truth.json http://127.0.0.1:3000
```
This prints `{"id": "VULN-1", "vulnerable": true, "status": 200}` for each runtime vulnerability. After a correct fix, the same check prints `vulnerable: false`, for example with status 403.

Verified on 2026-12-02, in `node:24-alpine` containers:
- All functional tests pass (6, 6 and 4).
- All four runtime exploits reproduce.
- A manual ownership fix on `orders-idor` turns VULN-1 from 200 to 403, and the tests still pass.
