"""Step-by-step fix guidance for findings without a safe automatic fix (D-047).

When no deterministic fix applies (and no model wrote one), the finding ends as "Manual fix
needed" with this guidance attached, written for a developer, specific to the finding's
file, route and framework, instead of a bare "fix failed".
"""

from __future__ import annotations

from pathlib import Path


def _framework(finding) -> str:
    from scans.apps import app_for_file

    apps = ((finding.scan.app_map or {}).get("framework") or {}).get("apps") or []
    app = app_for_file(apps, finding.file_path or "") or {}
    return app.get("framework") or ""


def _where(finding) -> str:
    place = finding.file_path or "the code"
    if finding.start_line:
        place += f" line {finding.start_line}"
    if finding.route:
        place += f" ({finding.http_method or ''} {finding.route})".replace("( ", "(")
    return place


def _auth_steps(framework: str) -> list[str]:
    if framework == "express" or framework == "":
        return [
            "Add a login: e.g. a users collection with hashed passwords (bcrypt) and a "
            "POST /login route that returns a signed token (jsonwebtoken) or starts a session "
            "(express-session).",
            "Write a middleware `requireLogin` that verifies the token/session and sets "
            "`req.user`; return 401 when it is missing or invalid.",
            "Apply it to every route that reads or changes data: `router.use(requireLogin)`.",
            "Store the owner on each record (e.g. `owner: req.user.id`) and filter every "
            "query by it: `Task.findOne({ _id: req.params.id, owner: req.user.id })`.",
        ]
    if framework == "django":
        return [
            "Protect the views with `@login_required` (or DRF `IsAuthenticated`).",
            "Add an owner ForeignKey to the model and filter by `request.user` in every query.",
        ]
    if framework in {"fastapi", "starlette"}:
        return [
            "Add an OAuth2/JWT login and a `get_current_user` dependency.",
            "Add `user = Depends(get_current_user)` to every data route and filter queries by "
            "the user's id.",
        ]
    if framework == "flask":
        return [
            "Add a login (e.g. Flask-Login) and decorate data routes with `@login_required`.",
            "Store an owner id on each record and filter queries by `current_user.id`.",
        ]
    return [
        "Require a login on every route that reads or changes data (401 without one).",
        "Store an owner on each record and filter every query by the logged-in user.",
    ]


def guidance(finding, workspace: Path | None = None) -> dict:
    """{'summary': one line, 'steps': [...]} for the finding."""
    cwe, category = finding.cwe_id or "", finding.category
    framework = _framework(finding)
    where = _where(finding)
    if cwe == "CWE-306":
        return {
            "summary": "The app has no login, so anyone who can reach it can read, change or "
            "delete these records. Adding authentication is a design change, so VibeShield "
            "does not do it automatically.",
            "steps": _auth_steps(framework),
        }
    if category == "broken_access_control" and finding.route and ":" in finding.route:
        return {
            "summary": f"{where} loads a record by id without checking that it belongs to "
            "the logged-in user.",
            "steps": [
                "After loading the record, compare its owner with the logged-in user and "
                "return 404 (or 403) when they differ, or load it with both conditions, e.g. "
                "`findOne({ _id: id, owner: currentUser.id })`.",
                "Do the same in the update and delete routes for this record type.",
                "Add a test: user A requesting user B's record must get 404/403.",
            ],
        }
    if category == "broken_access_control":
        return {
            "summary": f"{where} is an admin action without a role check.",
            "steps": [
                "Add a role check (e.g. `requireAdmin`) to this route, after the login check.",
                "Add a test: a normal user calling it must get 403.",
            ],
        }
    if category == "injection" and cwe == "CWE-79":
        return {
            "summary": f"{where} renders untrusted data as HTML.",
            "steps": [
                "Render the value as text instead of HTML (React escapes text automatically).",
                "If HTML is required, sanitize it first (e.g. DOMPurify) with a strict allow-list.",
            ],
        }
    if category == "injection":
        return {
            "summary": f"{where} builds a database query from user input.",
            "steps": [
                "Pass user input as query parameters (placeholders) instead of putting it in "
                "the query text.",
                "For MongoDB, reject objects where strings are expected (e.g. "
                "`String(req.body.email)`) so operators like `$ne` cannot be injected.",
            ],
        }
    if category == "exposed_secret":
        return {
            "summary": f"A secret is committed in {where}.",
            "steps": [
                "Move the value to an environment variable and read it from there.",
                "Rotate the leaked secret: it is in the git history even after the change.",
                "Add the variable name (without the value) to `.env.example`.",
            ],
        }
    if category == "vulnerable_dependency":
        from findings.dependencies import finding_entries

        entries = finding_entries(finding)
        steps = []
        for entry in entries[:15]:
            package, target = entry.get("package"), entry.get("recommended_version")
            steps.append(
                f"Upgrade {package} to {target} or later."
                if target
                else f"No fixed release of {package} is published yet: replace or remove it, "
                "or limit what untrusted input reaches it, and watch for a fix."
            )
        steps.append(
            "A package installed by another package is upgraded by upgrading that parent "
            "or by an override (npm `overrides`, Yarn `resolutions`). Then run your tests."
        )
        names = ", ".join(e.get("package", "?") for e in entries[:6])
        return {
            "summary": f"Known vulnerabilities in {names or 'a dependency'}"
            + (f" and {len(entries) - 6} more" if len(entries) > 6 else "")
            + ".",
            "steps": steps,
        }
    if category == "auth_weakness":
        return {
            "summary": f"Authentication at {where} can be bypassed or forged.",
            "steps": [
                "Use a signed token (JWT with a secret from the environment) or server-side "
                "sessions, and verify the signature on every request.",
                "Never trust user ids or roles sent by the client.",
            ],
        }
    return {"summary": f"Review {where}.", "steps": ["Fix the issue described in the finding."]}


def as_text(advice: dict) -> str:
    steps = "\n".join(f"{i}. {s}" for i, s in enumerate(advice["steps"], 1))
    return f"{advice['summary']}\n\nHow to fix:\n{steps}"
