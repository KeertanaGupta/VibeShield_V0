# Ground truth — notes-sqli

> INTENTIONALLY VULNERABLE benchmark. Machine-readable copy: `ground_truth.json`.

## VULN-1 — SQL injection in note search
- **Category:** injection · **OWASP:** A03:2021 · **CWE:** CWE-89
- **Location:** `src/app.js`, route `GET /api/notes/search` (string-concatenated SQL)
- **Reproduce:** as `alice`, `GET /api/notes/search?q=' OR 1=1 OR '` → returns Bob's private note.
- **Expected fix:** parameterised query (`... AND title LIKE ? ...` with `%q%` bound as a parameter).
- **Runtime-validatable:** yes.

## VULN-2 — Forgeable session tokens
- **Category:** auth_weakness · **OWASP:** A07:2021 · **CWE:** CWE-287 (token is predictable: CWE-330)
- **Location:** `src/session.js` — token = base64(`user:<id>`), accepted without any secret.
- **Reproduce:** without logging in, send `Authorization: Bearer dXNlcjoy` (base64 of `user:2`) to `GET /api/notes` → `200` with Bob's notes.
- **Expected fix:** issue random tokens (`crypto.randomBytes`) stored server-side (or HMAC-signed tokens with a secret from the environment); reject anything else with `401`.
- **Runtime-validatable:** yes.
