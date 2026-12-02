"""Zero-configuration sandbox settings (D-046).

A developer only connects a repository and clicks "Start scan". Everything the sandbox needs
is worked out from the code: how to build and start the app, its port, the helper services it
uses, its setup (migrations/seed), where users log in and sign up. The owner's explicit
"Advanced settings" always win; detection only fills what was left on its default.
"""

from __future__ import annotations

import json
import re
from pathlib import Path

# Defaults of ScanSettings that mean "not set by the owner" -> detect.
DEFAULT_START = "npm start"
DEFAULT_PORT = 3000
DEFAULT_LOGIN = "/api/login"

NODE_SERVICES = {
    "postgres": ("pg", "postgres", "pg-promise", "@neondatabase/serverless"),
    "mysql": ("mysql", "mysql2"),
    "mongo": ("mongoose", "mongodb"),
    "redis": ("redis", "ioredis", "bullmq", "bull"),
    "ollama": ("ollama", "@langchain/ollama", "ollama-ai-provider"),
}
PY_SERVICES = {
    "postgres": ("psycopg2", "psycopg2-binary", "psycopg", "asyncpg"),
    "mysql": ("pymysql", "mysqlclient", "mysql-connector-python", "aiomysql"),
    "mongo": ("pymongo", "motor", "mongoengine", "beanie"),
    "redis": ("redis", "celery", "rq"),
    "ollama": ("ollama", "langchain-ollama", "langchain_ollama"),
}
SOURCE_GLOBS = ("*.js", "*.ts", "*.mjs", "*.cjs", "*.py")
SKIP = {"node_modules", ".venv", "venv", "dist", "build", ".next", "__pycache__", ".git"}

LOGIN_PATH = re.compile(r"(?i)/(log-?in|sign-?in|sign_in|token|authenticate|auth|sessions?)/?$")
REGISTER_PATH = re.compile(r"(?i)/(register|sign-?up|sign_up|join|create-account|users)/?$")


def _source_texts(app_dir: Path, limit: int = 300) -> list[str]:
    texts = []
    for pattern in SOURCE_GLOBS:
        for path in sorted(app_dir.rglob(pattern)):
            if any(part in SKIP for part in path.relative_to(app_dir).parts):
                continue
            if path.stat().st_size > 300_000:
                continue
            texts.append(path.read_text(encoding="utf-8", errors="replace"))
            if len(texts) >= limit:
                return texts
    return texts


def _package(app_dir: Path) -> dict:
    try:
        return json.loads((app_dir / "package.json").read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return {}


def _python_deps(app_dir: Path) -> str:
    text = ""
    for name in ("requirements.txt", "pyproject.toml", "Pipfile", "setup.py"):
        path = app_dir / name
        if path.is_file():
            text += path.read_text(encoding="utf-8", errors="replace").lower() + "\n"
    return text


def detect_port(app: dict, sources: list[str]) -> int:
    """Python apps run on the port we give them; Node apps get PORT, but a hard-coded
    `listen(4000)` or `PORT || 4000` tells us the port the app uses when PORT is ignored."""
    if app.get("runtime") == "python":
        return 8000
    for text in sources:
        found = re.search(
            r"(?:listen\(\s*|PORT\s*(?:\|\||\?\?|=)\s*)(?:Number\()?['\"]?(\d{4,5})\b", text
        )
        if found and 1024 <= int(found.group(1)) <= 65535:
            return int(found.group(1))
    return DEFAULT_PORT


def detect_services(app: dict, app_dir: Path, sources: list[str]) -> list[str]:
    found = []
    if app.get("runtime") == "python":
        deps = _python_deps(app_dir)
        for service, names in PY_SERVICES.items():
            if any(re.search(rf"(^|[\s\"'\[,]){re.escape(n)}\b", deps, re.M) for n in names):
                found.append(service)
    else:
        pkg = _package(app_dir)
        deps = set(pkg.get("dependencies") or {}) | set(pkg.get("devDependencies") or {})
        for service, names in NODE_SERVICES.items():
            if deps & set(names):
                found.append(service)
        schema = next(iter(sorted(app_dir.glob("prisma/schema.prisma"))), None)
        if schema is not None:
            provider = re.search(r'provider\s*=\s*"(postgresql|mysql|mongodb)"', schema.read_text())
            if provider:
                found.append(
                    {"postgresql": "postgres", "mongodb": "mongo"}.get(
                        provider.group(1), provider.group(1)
                    )
                )
    if "ollama" not in found and any("11434" in text for text in sources):
        found.append("ollama")
    return list(dict.fromkeys(found))


def detect_build(app: dict, app_dir: Path) -> str:
    """TypeScript backends whose start script runs compiled output need `npm run build`."""
    if app.get("runtime") == "python":
        return ""
    pkg = _package(app_dir)
    scripts = pkg.get("scripts") or {}
    start = scripts.get("start", "") + " " + str(pkg.get("main", ""))
    if "build" in scripts and re.search(r"\b(dist|build|out|lib)/", start):
        return "npm run build"
    return ""


def detect_setup(app: dict, app_dir: Path) -> list[str]:
    if app.get("runtime") == "python":
        if app.get("framework") == "django":
            return ["python manage.py migrate --noinput"]
        if (app_dir / "alembic.ini").is_file():
            return ["alembic upgrade head"]
        return []
    scripts = _package(app_dir).get("scripts") or {}
    steps = [
        f"npm run {name}" for name in ("migrate", "db:migrate", "prisma:migrate") if name in scripts
    ][:1]
    if not steps and (app_dir / "prisma" / "schema.prisma").is_file():
        steps = ["npx prisma db push --skip-generate"]
    steps += [f"npm run {name}" for name in ("seed", "db:seed") if name in scripts][:1]
    return steps


def detect_start(app: dict, app_dir: Path) -> str:
    """Node: `npm start` when there is a start script, else the dev script or the entry file.
    Python commands are inferred later from the framework (D-041)."""
    if app.get("runtime") == "python":
        return DEFAULT_START
    pkg = _package(app_dir)
    scripts = pkg.get("scripts") or {}
    if "start" in scripts:
        return DEFAULT_START
    for entry in (
        pkg.get("main"),
        "server.js",
        "index.js",
        "app.js",
        "src/server.js",
        "src/index.js",
        "src/app.js",
    ):
        if entry and (app_dir / entry).is_file():
            return f"node {entry}"
    if "dev" in scripts:
        return "npm run dev"
    return DEFAULT_START


def _app_routes(routes: list[dict], app_path: str) -> list[dict]:
    prefix = "" if app_path in ("", ".") else app_path.rstrip("/") + "/"
    return [r for r in routes if (r.get("file") or "").startswith(prefix)]


def detect_auth_paths(app: dict, routes: list[dict], app_dir: Path) -> tuple[str, str]:
    """(login path, sign-up path) from the mapped routes of this app; '' when not found."""
    own = _app_routes(routes, app["path"])
    posts = [r for r in own if r.get("method") in {"POST", "ANY"}]
    login = next(
        (r["path"] for r in posts if LOGIN_PATH.search(r["path"]) and "logout" not in r["path"]), ""
    )
    register = next(
        (r["path"] for r in posts if REGISTER_PATH.search(r["path"]) and ":" not in r["path"]), ""
    )
    if app.get("framework") == "django":
        for urls in sorted(app_dir.rglob("urls.py")):
            text = urls.read_text(encoding="utf-8", errors="replace")
            found = re.search(
                r"path\(\s*['\"]([^'\"]*)['\"]\s*,\s*include\(\s*['\"]django\.contrib\.auth\.urls",
                text,
            )
            if found:
                login = "/" + (found.group(1).strip("/") + "/login/").lstrip("/")
                break
    return login, register


def detect(app: dict, workspace: Path, routes: list[dict]) -> dict:
    """Everything the sandbox needs for `app`, worked out from the code."""
    app_dir = workspace / app["path"]
    sources = _source_texts(app_dir)
    login, register = detect_auth_paths(app, routes, app_dir)
    return {
        "start_command": detect_start(app, app_dir),
        "build_command": detect_build(app, app_dir),
        "setup_commands": detect_setup(app, app_dir),
        "services": detect_services(app, app_dir, sources),
        "app_port": detect_port(app, sources),
        "login_path": login,
        "register_path": register,
    }
