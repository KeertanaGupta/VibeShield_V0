"""AI security memory (Feature 19, D-037).

Turns verified fixes into project-specific rules for AI coding assistants and merges them into
the repository's rules files inside one clearly marked, VibeShield-managed block.
"""

from __future__ import annotations

import re
from pathlib import Path

from django.db import transaction

from findings.models import SecurityRule

BEGIN = "<!-- vibeshield:security-rules:begin -->"
END = "<!-- vibeshield:security-rules:end -->"
RULE_FILES = (".cursorrules", "CLAUDE.md", "AGENTS.md", ".github/copilot-instructions.md")
BLOCK = re.compile(re.escape(BEGIN) + r".*?" + re.escape(END), re.S)


def _route_middlewares(finding) -> list[str]:
    for route in (finding.scan.app_map or {}).get("routes", []):
        if route["path"] == finding.route and route["method"] == finding.http_method:
            return route.get("middlewares", [])
    return []


def rules_for(finding) -> list[dict]:
    """Project-specific rules learned from one verified fix."""
    where = finding.file_path + (f":{finding.start_line}" if finding.start_line else "")
    route = f"{finding.http_method} {finding.route}".strip()
    category, cwe = finding.category, finding.cwe_id
    if category == "broken_access_control" and ":" in (finding.route or ""):
        return [
            {
                "key": f"{category}:{cwe}:ownership",
                "title": "Check ownership on every record loaded by id",
                "rule": "Any route that loads a record using an id from the URL or body must verify "
                "on the server that the record belongs to the logged-in user (`req.user`) "
                "and return 403 otherwise. Never rely on ids being hard to guess.",
                "example": f"Fixed in `{route}` ({where}) by comparing the owner id with "
                "`req.user.id` before responding.",
            }
        ]
    if category == "broken_access_control":
        guards = [m for m in _route_middlewares(finding) if re.search(r"(?i)admin|role", m)]
        guard = guards[0] if guards else "the admin/role check"
        prefix = "/".join(finding.route.split("/")[:3]) if finding.route else "admin routes"
        return [
            {
                "key": f"{category}:{cwe}:{prefix}",
                "title": "Protect admin routes with a role check",
                "rule": f"Routes under `{prefix}` must use `{guard}` in addition to the login check; "
                "being logged in is not the same as being an admin.",
                "example": f"Fixed in `{route}` ({where}).",
            }
        ]
    if category == "injection":
        return [
            {
                "key": f"{category}:{cwe}:parameterized-queries",
                "title": "Use parameterized queries only",
                "rule": "Never build SQL (or shell commands) by concatenating or interpolating request "
                "data. Use placeholders (`?` / `$1`) and pass values as parameters, e.g. "
                "`db.prepare(sql).all(...params)`.",
                "example": f"Fixed in `{route or where}` ({where}).",
            }
        ]
    if category == "auth_weakness":
        return [
            {
                "key": f"{category}:{cwe}:unforgeable-tokens",
                "title": "Session tokens must be unforgeable",
                "rule": "Issue session tokens with `crypto.randomBytes` (stored server-side) or sign "
                "them with a secret from the environment and verify the signature. Never use "
                "base64-encoded user ids or other guessable values as tokens.",
                "example": f"Fixed in {where}.",
            }
        ]
    if category == "exposed_secret":
        return [
            {
                "key": f"{category}:{cwe}:no-committed-secrets",
                "title": "Never commit credentials",
                "rule": "Do not put passwords, API keys, signing secrets or tokens in source code or "
                "config files. Read them from environment variables, document the variable "
                "names in `.env.example`, and keep `.env` out of git.",
                "example": f"A credential was removed from `{finding.file_path}`.",
            }
        ]
    if category == "vulnerable_dependency":
        from findings.dependencies import finding_entries

        entries = [e for e in finding_entries(finding) if e.get("recommended_version")]
        if not entries:
            return [
                {
                    "key": f"{category}:{cwe}",
                    "title": "Keep dependencies on a patched version",
                    "rule": "Do not add dependencies with known vulnerabilities.",
                    "example": "Upgraded after osv-scanner reported known advisories.",
                }
            ]
        return [
            {
                "key": f"{category}:{e['package']}",
                "title": f"Keep {e['package']} on a patched version",
                "rule": f"Keep `{e['package']}` at version {e['recommended_version']} or later; do "
                "not downgrade it or pin a vulnerable version. Prefer the latest patch release when "
                "adding dependencies.",
                "example": "Upgraded after osv-scanner reported known advisories.",
            }
            for e in entries[:10]
        ]
    return []


@transaction.atomic
def remember(finding) -> list[SecurityRule]:
    """Store/refresh the rules for a verified fix (idempotent per project + key)."""
    project = finding.scan.project
    saved = []
    for rule in rules_for(finding):
        obj, _ = SecurityRule.objects.update_or_create(
            project=project,
            key=rule["key"][:200],
            defaults={
                "source_finding": finding,
                "category": finding.category,
                "cwe_id": finding.cwe_id,
                "title": rule["title"][:200],
                "rule": rule["rule"],
                "example": rule["example"],
                "active": True,
            },
        )
        saved.append(obj)
    return saved


def render_block(rules) -> str:
    lines = [
        BEGIN,
        "## Security rules learned by VibeShield",
        "",
        "These rules come from vulnerabilities that were confirmed and fixed in this repository.",
        "Follow them when writing or changing code. (This section is managed by VibeShield;",
        "edit outside the markers.)",
        "",
    ]
    for index, rule in enumerate(rules, start=1):
        cwe = f" ({rule.cwe_id})" if rule.cwe_id else ""
        lines.append(f"{index}. **{rule.title}**{cwe}: {rule.rule}")
        if rule.example:
            lines.append(f"   - {rule.example}")
    lines.append(END)
    return "\n".join(lines)


def merge(existing: str | None, block: str) -> str:
    """Replace the managed block, append it, or create the file. Never touches other text."""
    if existing is None or not existing.strip():
        return block + "\n"
    if BLOCK.search(existing):
        return BLOCK.sub(lambda _: block, existing, count=1)
    separator = "" if existing.endswith("\n\n") else ("\n" if existing.endswith("\n") else "\n\n")
    return existing + separator + block + "\n"


def write_rules_files(project, workspace: Path) -> list[str]:
    """Write the project's active rules into every rules file under `workspace`."""
    rules = list(project.security_rules.filter(active=True))
    if not rules:
        return []
    block = render_block(rules)
    changed = []
    for name in RULE_FILES:
        path = workspace / name
        if path.is_symlink():
            continue
        current = path.read_text(encoding="utf-8") if path.is_file() else None
        merged = merge(current, block)
        if merged != current:
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(merged, encoding="utf-8")
            changed.append(name)
    return changed
