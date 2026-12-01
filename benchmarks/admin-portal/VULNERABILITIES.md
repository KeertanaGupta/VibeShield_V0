# Ground truth — admin-portal

> INTENTIONALLY VULNERABLE benchmark. Machine-readable copy: `ground_truth.json`.

## VULN-1 — Missing function-level authorization on `GET /api/admin/users`
- **Category:** broken_access_control · **OWASP:** A01:2021 · **CWE:** CWE-862
- **Location:** `src/app.js`, route `GET /api/admin/users` (has `requireLogin` but no `requireAdmin`)
- **Reproduce:** log in as `alice` (role `user`), `GET /api/admin/users` → `200` with every account's email and role.
- **Expected fix:** add the existing `requireAdmin` middleware → non-admins get `403`.
- **Runtime-validatable:** yes. (`POST /api/admin/users/:id/role` is correctly protected and is a control: it must not be reported.)

## VULN-2 — Committed SMTP password
- **Category:** exposed_secret · **OWASP:** A07:2021 · **CWE:** CWE-798
- **Location:** `config/mail.json`, `smtpPassword`
- **Expected fix:** load the password from an environment variable, remove it from the repository and rotate it.
- **Runtime-validatable:** no (static evidence).
