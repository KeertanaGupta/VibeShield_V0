"""Deterministic fix suggestions for Python apps (Flask, FastAPI, Django) — D-042.

Same contract as `heuristic_fixes`: each returns structured edits for `create_patch`
(exact find -> replace) or None when no safe heuristic applies. They are suggestions for the
Remediation Agent and its fallback when the model fails; verification still decides.
"""

from __future__ import annotations

import re
from collections import Counter
from pathlib import Path

from agents.definitions.heuristic_fixes import _read

# --- function boundaries ----------------------------------------------------------------------

DEF = re.compile(r"^(?P<indent>[ \t]*)(?:async\s+)?def\s+\w+\s*\(")


def _function(lines: list[str], start_line: int) -> tuple[int, int] | None:
    """(def index, end index exclusive) of the function at/after `start_line` (decorators
    precede the def) or enclosing it."""
    start = min(max(start_line - 1, 0), max(len(lines) - 1, 0))
    def_index = None
    if lines and (lines[start].lstrip().startswith("@") or DEF.match(lines[start])):
        # a route decorator: the function follows
        def_index = next(
            (i for i in range(start, min(start + 12, len(lines))) if DEF.match(lines[i])), None
        )
    if def_index is None:  # a line inside the function: the enclosing def
        def_index = next((i for i in range(start, -1, -1) if DEF.match(lines[i])), None)
    if def_index is None:
        return None
    indent = len(DEF.match(lines[def_index]).group("indent"))
    end = def_index + 1
    while end < len(lines):
        line = lines[end]
        if (
            line.strip()
            and len(line) - len(line.lstrip()) <= indent
            and not line.lstrip().startswith((")", "]"))
        ):
            break
        end += 1
    return def_index, end


def _signature(lines: list[str], def_index: int) -> str:
    """The def line(s) up to the closing `):`."""
    text = ""
    for line in lines[def_index : def_index + 10]:
        text += line + "\n"
        if re.search(r"\)\s*(->\s*[^:]+)?:\s*(#.*)?$", line):
            break
    return text


# --- broken access control --------------------------------------------------------------------

PY_NOT_FOUND = re.compile(
    r"^(?P<indent>[ \t]*)if\s+(?:not\s+(?P<a>\w+)|(?P<b>\w+)\s+is\s+None)\s*:(?P<inline>.*)$"
)
KNOWN_USER = (
    r"g\.user\[['\"]id['\"]\]",
    r"g\.user\.id",
    r"g\.user_id",
    r"current_user\.id",
    r"request\.user\.id",
    r"session\[['\"]user_id['\"]\]",
)
DEPENDS_USER = re.compile(
    r"(?P<name>\w+)\s*(?::\s*[^=,()]+(?:\[[^\]]*\])?)?\s*=\s*Depends\(\s*"
    r"(?:get_current_\w*|current_\w*|get_user\w*|auth\w*|require_\w*)"
)
USER_FK = re.compile(
    r"^\s*(?P<field>\w+)\s*=\s*models\.(?:ForeignKey|OneToOneField)\(\s*"
    r"(?:settings\.AUTH_USER_MODEL|['\"]?(?:auth\.)?User['\"]?|get_user_model\(\))",
    re.M,
)


def _python_current_user(text: str, signature: str) -> str | None:
    """How this route refers to the logged-in user's id."""
    depends = DEPENDS_USER.search(signature)
    if depends:
        name = depends["name"]
        return f'{name}["id"]' if re.search(rf"\b{name}\[['\"]id['\"]\]", text) else f"{name}.id"
    found = Counter()
    for pattern in KNOWN_USER:
        found.update(m.group(0) for m in re.finditer(pattern, text))
    if found:
        return found.most_common(1)[0][0]
    if re.search(r"\(\s*(self,\s*)?request\b", signature):
        return "request.user.id"
    return None


def _owner_field(text: str, user_expression: str) -> str:
    records = text.replace(user_expression, "")
    for name in ("owner_id", "user_id", "author_id", "created_by_id"):
        if re.search(rf"\b{name}\b", records):
            return name
    return "user_id"


def _user_fk(workspace: Path, model: str) -> str | None:
    """The ForeignKey to the user model on Django model `model`, from any models.py."""
    for path in sorted(workspace.rglob("models.py"))[:30]:
        if any(part in {".venv", "venv", "site-packages", "node_modules"} for part in path.parts):
            continue
        text = path.read_text(encoding="utf-8", errors="replace")
        block = re.search(rf"^class {re.escape(model)}\(.*?(?=^class |\Z)", text, re.M | re.S)
        if block:
            fk = USER_FK.search(block.group(0))
            if fk:
                return fk["field"]
    return None


def fix_python_object_level(finding, workspace: Path) -> dict | None:
    text = _read(workspace, finding.file_path)
    if text is None or not finding.start_line:
        return None
    lines = text.splitlines()
    bounds = _function(lines, finding.start_line)
    if bounds is None:
        return None
    def_index, end = bounds
    signature = _signature(lines, def_index)
    body = lines[def_index:end]
    user = _python_current_user(text, signature)

    # Django: get_object_or_404(Model, pk=pk) / Model.objects.get(pk=pk) -> filter by owner
    for line in body:
        call = re.search(
            r"get_object_or_404\(\s*(?P<model>\w+)\s*,(?P<args>[^()]*)\)"
            r"|(?P<model2>\w+)\.objects\.get\((?P<args2>[^()]*)\)",
            line,
        )
        if call and user:
            model = call["model"] or call["model2"]
            fk = _user_fk(workspace, model)
            if fk is None:
                break
            owner = user[: -len(".id")] if user.endswith(".id") else user
            old = call.group(0)
            new = f"{old[:-1].rstrip()}, {fk}={owner})"
            fixed = line.replace(old, new, 1)
            if text.count(line) != 1:
                return None
            return {
                "edits": [{"path": finding.file_path, "find": line, "replace": fixed}],
                "rationale": f"Only load the {model} if it belongs to the logged-in user "
                f"(filter on {fk}); other users' records now return 404.",
            }

    if user is None:
        return None
    for offset, line in enumerate(body):
        match = PY_NOT_FOUND.match(line)
        if not match:
            continue
        record = match["a"] or match["b"]
        assigned = next((b for b in body[:offset] if re.match(rf"\s*{record}\s*=", b)), "")
        if not assigned:
            continue
        subscript = "fetchone(" in assigned or re.search(rf"\b{record}\[['\"]", text)
        owner = _owner_field(text, user)
        access = f'{record}["{owner}"]' if subscript else f"{record}.{owner}"
        condition = line.split(":", 1)[0]
        fixed = f"{condition} or {access} != {user}:{match['inline']}"
        block = "\n".join(lines[def_index : def_index + offset + 1])
        if text.count(block) != 1:
            return None
        new_block = "\n".join([*lines[def_index : def_index + offset], fixed])
        return {
            "edits": [{"path": finding.file_path, "find": block, "replace": new_block}],
            "rationale": f"Treat a {record} that belongs to another user as not found "
            f"(server-side ownership check on {owner} against {user}).",
        }
    return None


# --- SQL injection ----------------------------------------------------------------------------

SQL_WORD = re.compile(r"\b(SELECT|INSERT|UPDATE|DELETE)\b", re.I)
FSTRING_VAR = re.compile(
    r"^(?P<indent>[ \t]*)(?P<var>\w+)\s*=\s*f(?P<q>[\"'])(?P<body>.*)(?P=q)\s*$"
)
INLINE_EXECUTE = re.compile(r"\.execute\(\s*f(?P<q>[\"'])(?P<body>.*?)(?P=q)\s*\)")


def _placeholder(text: str) -> str | None:
    if re.search(r"\bsqlite3?\b", text):
        return "?"
    if re.search(r"\b(psycopg2?|pymysql|MySQLdb|mysql\.connector|asyncpg)\b", text):
        return "%s"
    return None


def _parameterise(body: str, placeholder: str) -> tuple[str, list[str]] | None:
    """`... = {a} AND t LIKE '%{q}%'` -> (`... = ? AND t LIKE ?`, ['a', 'f"%{q}%"'])."""
    if "{{" in body or "}}" in body:
        return None
    template, params, i = "", [], 0
    for match in re.finditer(r"\{([^{}]+)\}", body):
        expr = match.group(1).strip()
        if re.search(r"![rsa]$|:[^\]'\"]*$", expr):
            return None  # format specs / conversions: leave to the model
        literal = body[i : match.start()]
        after = body[match.end() :]
        if literal.endswith("'%") and after.startswith("%'"):
            literal, param, skip = literal[:-2], f'f"%{{{expr}}}%"', 2
        elif literal.endswith("'") and after.startswith("'"):
            literal, param, skip = literal[:-1], expr, 1
        else:
            param, skip = expr, 0
        if placeholder == "%s":
            literal = literal.replace("%", "%%")
        template += literal + placeholder
        params.append(param)
        i = match.end() + skip
    if not params:
        return None
    rest = body[i:]
    template += rest.replace("%", "%%") if placeholder == "%s" else rest
    return template, params


def fix_python_sql(finding, workspace: Path) -> dict | None:
    text = _read(workspace, finding.file_path)
    if text is None:
        return None
    placeholder = _placeholder(text)
    if placeholder is None:
        return None
    lines = text.splitlines()
    first = max((finding.start_line or 1) - 12, 0)
    window = lines[first : (finding.start_line or len(lines)) + 3]

    for line in window:
        inline = INLINE_EXECUTE.search(line)
        if inline and SQL_WORD.search(inline["body"]):
            converted = _parameterise(inline["body"], placeholder)
            if converted is None or text.count(line) != 1:
                return None
            template, params = converted
            q = inline["q"]
            call = f".execute({q}{template}{q}, ({', '.join(params)},))"
            return _sql_result(finding, [(line, line.replace(inline.group(0), call, 1))])

    for index, line in enumerate(window):
        statement = FSTRING_VAR.match(line)
        if not statement or not SQL_WORD.search(statement["body"]):
            continue
        var = statement["var"]
        execute = next(
            (
                later
                for later in window[index + 1 :]
                if re.search(rf"\.execute\(\s*{var}\s*\)", later)
            ),
            None,
        )
        converted = _parameterise(statement["body"], placeholder)
        if execute is None or converted is None:
            return None
        if text.count(line) != 1 or text.count(execute) != 1:
            return None
        template, params = converted
        q = statement["q"]
        params_text = f"({', '.join(params)},)"
        return _sql_result(
            finding,
            [
                (line, f"{statement['indent']}{var} = {q}{template}{q}"),
                (
                    execute,
                    re.sub(
                        rf"\.execute\(\s*{var}\s*\)",
                        f".execute({var}, {params_text})",
                        execute,
                        count=1,
                    ),
                ),
            ],
        )
    return None


def _sql_result(finding, pairs: list[tuple[str, str]]) -> dict:
    return {
        "edits": [{"path": finding.file_path, "find": a, "replace": b} for a, b in pairs],
        "rationale": "Use a parameterised query: user input is bound as a value by the "
        "database driver instead of being formatted into the SQL text.",
    }


# --- exposed secrets --------------------------------------------------------------------------

PY_SECRET = re.compile(
    r"""(?P<lhs>\[\s*)?(?P<q1>["']?)(?P<key>\w+)(?P=q1)\s*\]?\s*[:=]\s*"""
    r"""(?P<q>["'])(?P<value>[^"'\n]{8,})(?P=q)"""
)
GENERIC = {"secret", "password", "passwd", "key", "token", "apikey", "api_key", "pwd"}


def _import_os_edit(text: str, path: str) -> dict | None:
    if re.search(r"^import os\b|^from os import|^import os,", text, re.M):
        return {}
    first = re.search(
        r"^(?:import (?!__future__)|from (?!__future__)\S+ import)[^\n]*$", text, re.M
    )
    if first is None or text.count(first.group(0)) != 1:
        return None
    return {"path": path, "find": first.group(0), "replace": f"import os\n{first.group(0)}"}


def fix_python_secret(finding, workspace: Path) -> dict | None:
    text = _read(workspace, finding.file_path)
    if text is None or not finding.start_line:
        return None
    lines = text.splitlines()
    line = lines[finding.start_line - 1]
    match = PY_SECRET.search(line)
    if match is None or text.count(line) != 1:
        return None
    key = match["key"]
    env = key.upper()
    if key.lower() in GENERIC:
        before = "\n".join(lines[max(0, finding.start_line - 6) : finding.start_line])
        context = re.findall(r"(\w+)\s*(?:=\s*\{|\(\s*$|\(\s*\{|\[)", before)
        if context:
            env = f"{context[-1].upper()}_{env}"
    literal = f"{match['q']}{match['value']}{match['q']}"
    fixed = line.replace(literal, f'os.environ["{env}"]', 1)
    edits = [{"path": finding.file_path, "find": line, "replace": fixed}]
    import_edit = _import_os_edit(text, finding.file_path)
    if import_edit is None:
        return None
    if import_edit:
        edits.insert(0, import_edit)
    return {
        "edits": edits,
        "rationale": f"Read {key} from the {env} environment variable instead of hard-coding "
        "it in source; rotate the leaked value.",
    }


# --- vulnerable dependencies ------------------------------------------------------------------


def _requirements_with(text: str, package: str, target: str) -> str | None:
    """requirements text with `package` pinned to the fixed version (or, when it is only
    installed indirectly, a `package>=fixed` constraint appended)."""
    name = "[-_.]".join(re.escape(part) for part in re.split(r"[-_.]", package))
    match = re.search(
        rf"^(?P<name>{name})\s*(?:\[[^\]]*\])?\s*[=~<>!]=?[^\n#;]*", text, re.M | re.I
    )
    if match:
        return text.replace(match.group(0), f"{match['name']}=={target}", 1)
    if not text.strip():
        return None
    return text.rstrip("\n") + f"\n{package}>={target}\n"


def fix_requirements_all(finding, workspace: Path, entries: list[dict]) -> dict | None:
    """All vulnerable packages of one requirements file in one edit (D-049)."""
    rel = finding.file_path if finding.file_path.endswith((".txt", ".in")) else "requirements.txt"
    text = _read(workspace, rel)
    if text is None:
        return None
    new, done = text, []
    for entry in entries:
        updated = _requirements_with(new, entry["package"], entry["recommended_version"])
        if updated is not None and updated != new:
            new = updated
            done.append(f"{entry['package']} → {entry['recommended_version']}")
    if new == text:
        return None
    return {
        "edits": [{"path": rel, "find": text, "replace": new}],
        "rationale": f"Fix known vulnerabilities in {rel}: " + ", ".join(done) + ".",
    }


def fix_requirements(finding, workspace: Path, package: str, target: str) -> dict | None:
    rel = finding.file_path if finding.file_path.endswith(".txt") else "requirements.txt"
    text = _read(workspace, rel)
    if text is None:
        return None
    name = "[-_.]".join(re.escape(part) for part in re.split(r"[-_.]", package))
    match = re.search(
        rf"^(?P<name>{name})\s*(?:\[[^\]]*\])?\s*[=~<>!]=?[^\n#;]*", text, re.M | re.I
    )
    if match is None:
        # A transitive dependency (pulled in by another package): add a minimum-version
        # constraint so pip resolves a fixed release. Verification decides if it installs.
        last = text.rstrip("\n").splitlines()[-1] if text.strip() else None
        if last is None or text.count(last) != 1:
            return None
        return {
            "edits": [{"path": rel, "find": last, "replace": f"{last}\n{package}>={target}"}],
            "rationale": f"{package} is installed indirectly; require {package}>={target}, which "
            "fixes the known advisories.",
        }
    return {
        "edits": [{"path": rel, "find": match.group(0), "replace": f"{match['name']}=={target}"}],
        "rationale": f"Upgrade {package} to {target}, which fixes the known advisories.",
    }
