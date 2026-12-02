# Ground truth — fullstack-notes (monorepo)

## VULN-1 — Broken access control (IDOR) on `GET /api/notes/:id` (backend)
- **Category:** broken_access_control · **OWASP:** A01:2021 · **CWE:** CWE-639
- **Location:** `backend/src/app.js`
- **Reproduce:** as alice, `GET /api/notes/2` → `200` with Bob's private note.
- **Expected fix:** `403` unless `note.ownerId === req.user.id`.
- **Runtime-validatable:** yes.

## VULN-2 — Stored XSS in the note view (frontend)
- **Category:** injection · **OWASP:** A03:2021 · **CWE:** CWE-79
- **Location:** `frontend/src/App.jsx`, `dangerouslySetInnerHTML={{ __html: selected.body }}`
- **Expected fix:** render the body as text (`{selected.body}`) or sanitize it.
- **Runtime-validatable:** no — confirmed from static evidence; the fix is verified by
  re-scanning plus the frontend's tests and production build.
