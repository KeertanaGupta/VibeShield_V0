"""Deterministic fix suggestions for common vibe-coding mistakes (Feature 8).

They are offered to the Remediation Agent as `suggested_edits` (the LLM may accept, change or
ignore them) and are what the mock provider applies in offline runs. Each returns structured
edits for `create_patch` (exact find -> replace), or None when no safe heuristic applies.
"""

from __future__ import annotations

import re
from collections import Counter
from pathlib import Path, PurePosixPath


def _read(workspace: Path, rel: str) -> str | None:
    path = workspace / rel
    return path.read_text(encoding="utf-8") if rel and path.is_file() else None


def _indent(line: str) -> str:
    return line[: len(line) - len(line.lstrip())]


# --- broken access control --------------------------------------------------------------------

NOT_FOUND = re.compile(r"^\s*if \(!(\w+)\) return res\.status\(404\)[^\n]*$")
CURRENT_USER = re.compile(
    r"\breq\.(?:user\.id|session\.userId|session\.user_id|session\.user\.id|userId|auth\.userId)\b"
)


def _current_user_expression(text: str) -> str:
    """How this codebase refers to the logged-in user's id (req.user.id, req.session.userId…)."""
    found = Counter(CURRENT_USER.findall(text))
    return found.most_common(1)[0][0] if found else "req.user.id"


def fix_object_level(finding, workspace: Path) -> dict | None:
    text = _read(workspace, finding.file_path)
    if text is None or not finding.start_line:
        return None
    lines = text.splitlines()
    window = range(finding.start_line - 1, min(finding.start_line + 30, len(lines)))
    for index in window:
        match = NOT_FOUND.match(lines[index])
        if not match or index == 0:
            continue
        record = match.group(1)
        current_user = _current_user_expression(text)
        # owner column/field names used for records (ignore the req.* user expressions)
        records_text = CURRENT_USER.sub("", text)
        owners = Counter(re.findall(r"\b(owner_id|ownerId)\b", records_text))
        users = Counter(re.findall(r"\b(user_id|userId)\b", records_text))
        fields = owners or users  # an explicit owner column wins over generic user ids
        owner_field = fields.most_common(1)[0][0] if fields else "userId"
        block = "\n".join(lines[index - 1 : index + 1])
        check = (
            f"{_indent(lines[index])}if ({record}.{owner_field} !== {current_user}) "
            'return res.status(403).json({ error: "forbidden" });'
        )
        return {
            "edits": [{"path": finding.file_path, "find": block, "replace": f"{block}\n{check}"}],
            "rationale": f"Return 403 unless the {record} belongs to the logged-in user "
            f"(server-side ownership check on {owner_field}).",
        }
    return None


def fix_function_level(finding, workspace: Path) -> dict | None:
    text = _read(workspace, finding.file_path)
    if text is None or not finding.start_line:
        return None
    guard = re.search(
        r"function\s+(require(?:Admin|Role)\w*)\s*\(|const\s+(require(?:Admin|Role)\w*)\s*=", text
    )
    if guard is None:
        return None
    name = guard.group(1) or guard.group(2)
    line = text.splitlines()[finding.start_line - 1]
    login = re.search(r"\b(require\w*|authenticate\w*|ensure\w*)\s*,", line)
    if login is None or name in line:
        return None
    fixed = line.replace(f"{login.group(1)},", f"{login.group(1)}, {name},", 1)
    return {
        "edits": [{"path": finding.file_path, "find": line, "replace": fixed}],
        "rationale": f"Add the existing `{name}` middleware so only admins can call "
        f"{finding.http_method} {finding.route}.",
    }


# --- injection --------------------------------------------------------------------------------

LITERAL = re.compile(r'"(?:[^"\\]|\\.)*"|\'(?:[^\'\\]|\\.)*\'')


def _split_concat(expression: str) -> list[tuple[str, str]]:
    """Split `"a" + x + "b"` into [("lit","a"), ("expr","x"), ("lit","b")]."""
    parts, buffer, i = [], "", 0
    while i < len(expression):
        char = expression[i]
        if char in "\"'":
            match = LITERAL.match(expression, i)
            if match is None:
                return []
            if buffer.strip():
                parts.append(("expr", buffer.strip()))
            buffer = ""
            parts.append(("lit", match.group(0)[1:-1]))
            i = match.end()
            continue
        if char == "+":
            if buffer.strip():
                parts.append(("expr", buffer.strip()))
            buffer = ""
        else:
            buffer += char
        i += 1
    if buffer.strip():
        parts.append(("expr", buffer.strip()))
    return parts


def fix_sql_concat(finding, workspace: Path) -> dict | None:
    text = _read(workspace, finding.file_path)
    if text is None:
        return None
    statement = re.search(
        r"(?P<indent>[ \t]*)const (?P<var>\w+) =\s*(?P<expr>[^;]*?\+[^;]*?);", text
    )
    if statement is None or "SELECT" not in statement["expr"].upper():
        return None
    parts = _split_concat(statement["expr"])
    if not parts:
        return None
    template, params = "", []
    for index, (kind, value) in enumerate(parts):
        if kind == "lit":
            template += value
            continue
        nxt = parts[index + 1][1] if index + 1 < len(parts) and parts[index + 1][0] == "lit" else ""
        prefix = suffix = ""
        if template.endswith("'%") and nxt.startswith("%'"):
            template, prefix, suffix = template[:-2], "%", "%"
            parts[index + 1] = ("lit", nxt[2:])
        elif template.endswith("'") and nxt.startswith("'"):
            template = template[:-1]
            parts[index + 1] = ("lit", nxt[1:])
        template += "?"
        params.append(f"`{prefix}${{{value}}}{suffix}`" if prefix else value)
    var = statement["var"]
    call = re.search(rf"\.prepare\({var}\)\.(all|get|run)\(\)", text)
    if call is None:
        return None
    indent = statement["indent"]
    replacement = (
        f'{indent}const {var} = "{template}";\n{indent}const params = [{", ".join(params)}];'
    )
    return {
        "edits": [
            {"path": finding.file_path, "find": statement.group(0), "replace": replacement},
            {
                "path": finding.file_path,
                "find": call.group(0),
                "replace": f".prepare({var}).{call.group(1)}(...params)",
            },
        ],
        "rationale": "Use a parameterised query: user input is bound as a value instead of "
        "being concatenated into the SQL text.",
    }


# --- exposed secrets --------------------------------------------------------------------------


def _env_name(key: str) -> str:
    return re.sub(r"(?<!^)(?=[A-Z])", "_", key).upper().replace("-", "_")


GENERIC_KEYS = {"secret", "password", "passwd", "key", "token", "apikey", "api_key"}


def fix_secret(finding, workspace: Path) -> dict | None:
    text = _read(workspace, finding.file_path)
    if text is None or not finding.start_line:
        return None
    line = text.splitlines()[finding.start_line - 1]
    match = re.search(r"""["']?(\w+)["']?\s*[:=]\s*(["'])([^"']{8,})\2""", line)
    if match is None:
        return None
    key, quote, _secret = match.groups()
    env = _env_name(key)
    if key.lower() in GENERIC_KEYS:
        # `session({ secret: ... })` -> SESSION_SECRET rather than a bare SECRET
        nearby = text.splitlines()[max(0, finding.start_line - 4) : finding.start_line]
        before = "\n".join(nearby)
        call = re.findall(r"(\w+)\(\s*\{", before)
        if call:
            env = f"{_env_name(call[-1])}_{env}"
    if finding.file_path.endswith(".json"):
        fixed = line.replace(f"{quote}{match.group(3)}{quote}", '""', 1)
        edits = [{"path": finding.file_path, "find": line, "replace": fixed}]
        if not (workspace / ".env.example").exists():
            edits.append(
                {
                    "path": ".env.example",
                    "find": None,
                    "replace": f"# Set real values in the environment, never in git.\n{env}=\n",
                }
            )
        rationale = (
            f"Remove the committed {key} from {finding.file_path}; provide it through "
            f"the {env} environment variable and rotate the leaked value."
        )
    else:
        typescript = finding.file_path.endswith((".ts", ".tsx", ".mts", ".cts"))
        lookup = f"process.env.{env}" + ("!" if typescript else "")
        fixed = line.replace(f"{quote}{match.group(3)}{quote}", lookup, 1)
        edits = [{"path": finding.file_path, "find": line, "replace": fixed}]
        rationale = (
            f"Read {key} from the {env} environment variable instead of hardcoding it; "
            "rotate the leaked value."
        )
    return {"edits": edits, "rationale": rationale}


# --- vulnerable dependencies ------------------------------------------------------------------


def fix_dependency(finding, workspace: Path) -> dict | None:
    """Upgrade every fixable package of the finding in ONE edit of its manifest (D-049):
    one patch, one sandbox run and one pull request per package.json / requirements.txt."""
    from findings.dependencies import finding_entries, fixable

    entries = fixable(finding_entries(finding))
    if not entries:
        return None
    rel = finding.file_path or "package.json"
    if rel.endswith((".txt", ".in")):
        from agents.definitions.python_fixes import fix_requirements_all

        return fix_requirements_all(finding, workspace, entries)
    if PurePosixPath(rel).name != "package.json":  # e.g. backend/package-lock.json
        rel = str(PurePosixPath(rel).parent / "package.json")
    text = _read(workspace, rel)
    if text is None and rel != "package.json":
        rel, text = "package.json", _read(workspace, "package.json")
    if text is None:
        return None
    new, direct, overridden = text, [], []
    for entry in entries:  # direct dependencies first: an in-place version change
        package, target = entry["package"], entry["recommended_version"]
        match = re.search(rf'"{re.escape(package)}"\s*:\s*"[~^]?[\d.]+[^"]*"', new)
        if match:
            new = new.replace(match.group(0), f'"{package}": "^{target}"', 1)
            direct.append(f"{package} → {target}")
    folder = workspace / PurePosixPath(rel).parent
    for entry in entries:  # then indirect ones: a package-manager override
        package, target = entry["package"], entry["recommended_version"]
        if f"{package} → {target}" in direct:
            continue
        updated, manager = _with_override(new, folder, package, target)
        if updated is not None:
            new = updated
            overridden.append(f"{package} → {target}")
    if new == text:
        return None
    parts = []
    if direct:
        parts.append("upgrade " + ", ".join(direct))
    if overridden:
        parts.append(
            f"force fixed versions of indirect packages with a {manager} override: "
            + ", ".join(overridden)
        )
    return {
        "edits": [{"path": rel, "find": text, "replace": new}],
        "rationale": ("Fix known vulnerabilities in " + rel + ": " + "; ".join(parts) + ".")[:2900],
    }


def _with_override(text: str, folder: Path, package: str, target: str) -> tuple[str | None, str]:
    """package.json text with a fixed version forced for an indirectly installed package
    (D-047): npm `overrides`, Yarn `resolutions` or pnpm `pnpm.overrides`."""
    import json

    manager = (
        "pnpm"
        if (folder / "pnpm-lock.yaml").is_file()
        else ("Yarn" if (folder / "yarn.lock").is_file() else "npm")
    )
    try:
        data = json.loads(text)
    except json.JSONDecodeError:
        return None, manager
    if not isinstance(data, dict):
        return None, manager
    if manager == "pnpm":
        section = data.setdefault("pnpm", {}).setdefault("overrides", {})
    elif manager == "Yarn":
        section = data.setdefault("resolutions", {})
    else:
        section = data.setdefault("overrides", {})
    if not isinstance(section, dict) or isinstance(section.get(package), dict):
        return None, manager  # a nested override already exists: leave it to a human
    section[package] = f"^{target}"
    indent = re.search(r"^([ \t]+)\"", text, re.M)
    new = json.dumps(data, indent=indent.group(1) if indent else 2, ensure_ascii=False)
    return new + ("\n" if text.endswith("\n") else ""), manager


def fix_transitive_dependency(
    workspace: Path, rel: str, text: str, package: str, target: str, extra: dict
) -> dict | None:
    """One indirectly installed package, forced to a fixed version with an override."""
    new, manager = _with_override(text, workspace / PurePosixPath(rel).parent, package, target)
    if new is None:
        return None
    return {
        "edits": [{"path": rel, "find": text, "replace": new}],
        "rationale": f"{package} is installed indirectly (by another package). Force version "
        f"^{target} with a {manager} override, which fixes "
        f"{len(extra.get('advisories', [])) or 'the'} known advisories.",
    }


REACT_HTML = re.compile(
    r"<(?P<tag>[a-zA-Z][\w.]*)(?P<attrs>[^<>]*?)\s+dangerouslySetInnerHTML=\{\{\s*__html:\s*"
    r"(?P<expr>[^{}]+?)\s*\}\}(?P<rest>[^<>]*?)\s*/>"
)


def fix_react_html(finding, workspace: Path) -> dict | None:
    """Render user data as text instead of raw HTML (React escapes text content)."""
    text = _read(workspace, finding.file_path)
    if text is None or not finding.start_line:
        return None
    lines = text.splitlines()
    for line in lines[max(finding.start_line - 2, 0) : finding.start_line + 3]:
        match = REACT_HTML.search(line)
        if match and text.count(match.group(0)) == 1:
            attrs = (match["attrs"] + match["rest"]).rstrip()
            fixed = f"<{match['tag']}{attrs}>{{{match['expr'].strip()}}}</{match['tag']}>"
            return {
                "edits": [{"path": finding.file_path, "find": match.group(0), "replace": fixed}],
                "rationale": "Render the value as text (React escapes it) instead of injecting "
                "it as raw HTML with dangerouslySetInnerHTML.",
            }
    return None


def suggest(finding, workspace: Path) -> dict | None:
    if (finding.file_path or "").endswith(".py"):
        from agents.definitions import python_fixes as py

        if finding.category == "broken_access_control":
            return py.fix_python_object_level(finding, workspace)
        if finding.category == "injection":
            return py.fix_python_sql(finding, workspace)
        if finding.category == "exposed_secret":
            return py.fix_python_secret(finding, workspace)
        return None
    if finding.category == "broken_access_control":
        if ":" in (finding.route or ""):
            return fix_object_level(finding, workspace)
        return fix_function_level(finding, workspace)
    if finding.category == "injection":
        return fix_react_html(finding, workspace) or fix_sql_concat(finding, workspace)
    if finding.category == "exposed_secret":
        return fix_secret(finding, workspace)
    if finding.category == "vulnerable_dependency":
        return fix_dependency(finding, workspace)
    return None  # auth weaknesses need a real design change -> LLM
