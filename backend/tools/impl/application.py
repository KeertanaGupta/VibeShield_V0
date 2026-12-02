"""Application tools (design doc §11): detect_framework, discover_routes, inspect_dependencies,
inspect_config. Static parsing only — repository code is never executed or imported.
"""

from __future__ import annotations

import json
import os
import re
from pathlib import Path

from pydantic import Field

from tools.guards import relative_to_workspace, resolve_in_workspace
from tools.registry import ToolArgs, ToolContext, ToolError, tool

SKIP_DIRS = {
    "node_modules",
    ".git",
    ".next",
    "dist",
    "build",
    "coverage",
    "test",
    "tests",
    "__tests__",
    ".venv",
    "venv",
    "site-packages",
    "__pycache__",
}
SOURCE_EXT = {".js", ".cjs", ".mjs", ".ts", ".tsx", ".jsx", ".py"}
MAX_FILES = 2000

FRAMEWORKS = [  # (dependency, framework name)
    ("next", "nextjs"),
    ("@nestjs/core", "nestjs"),
    ("fastify", "fastify"),
    ("koa", "koa"),
    ("express", "express"),
    ("hono", "hono"),
]
DATABASES = {
    "pg": "postgresql",
    "mysql": "mysql",
    "mysql2": "mysql",
    "sqlite3": "sqlite",
    "better-sqlite3": "sqlite",
    "mongoose": "mongodb",
    "mongodb": "mongodb",
    "prisma": "prisma",
    "@prisma/client": "prisma",
    "sequelize": "sequelize",
    "knex": "knex",
    "drizzle-orm": "drizzle",
    "typeorm": "typeorm",
    "redis": "redis",
}
AUTH_LIBS = {
    "jsonwebtoken",
    "passport",
    "next-auth",
    "express-session",
    "bcrypt",
    "bcryptjs",
    "argon2",
    "@auth/core",
    "lucia",
    "iron-session",
    "cookie-session",
}
AUTH_MIDDLEWARE = re.compile(
    r"(?i)(auth|login|session|user|jwt|token|protect|guard|verify|ensure|admin|role|permission)"
)


class NoArgs(ToolArgs):
    pass


def _package_json(ctx: ToolContext) -> dict:
    path = resolve_in_workspace(ctx, "package.json")
    if not path.is_file():
        return {}
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise ToolError(f"package.json is not valid JSON: {exc}") from exc


def _source_files(root: Path):
    count = 0
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS)
        for name in sorted(filenames):
            path = Path(dirpath) / name
            if path.suffix in SOURCE_EXT and not path.is_symlink():
                count += 1
                if count > MAX_FILES:
                    return
                yield path


# --- detect_framework -------------------------------------------------------------------------


@tool("detect_framework", NoArgs, needs_workspace=True)
def detect_framework(ctx: ToolContext, args: NoArgs) -> dict:
    from scans.apps import detect_apps, primary_app

    assert ctx.workspace is not None
    apps = detect_apps(ctx.workspace)
    primary = primary_app(apps)
    # In a monorepo describe the app the sandbox runs (the backend) and list every app.
    root = ctx.workspace
    if primary and primary["path"] != ".":
        root = ctx.workspace / primary["path"]
    try:
        pkg = json.loads((root / "package.json").read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        pkg = _package_json(ctx)
    all_deps: dict = {}
    for app in apps:
        try:
            app_pkg = json.loads(
                (ctx.workspace / app["path"] / "package.json").read_text(encoding="utf-8")
            )
            all_deps.update(app_pkg.get("dependencies") or {})
            all_deps.update(app_pkg.get("devDependencies") or {})
        except (OSError, json.JSONDecodeError):
            pass
    deps = {**pkg.get("dependencies", {}), **pkg.get("devDependencies", {})}
    framework = next((name for dep, name in FRAMEWORKS if dep in deps), "unknown")
    has_ts = (root / "tsconfig.json").is_file()
    next_router = None
    if framework == "nextjs":
        if (root / "app").is_dir() or (root / "src" / "app").is_dir():
            next_router = "app"
        elif (root / "pages").is_dir() or (root / "src" / "pages").is_dir():
            next_router = "pages"
    return {
        "framework": framework,
        "framework_version": deps.get({v: k for k, v in FRAMEWORKS}.get(framework, ""), None),
        "language": "typescript" if has_ts else "javascript",
        "module_type": pkg.get("type", "commonjs"),
        "node_engine": (pkg.get("engines") or {}).get("node"),
        "scripts": {
            k: v
            for k, v in (pkg.get("scripts") or {}).items()
            if k in {"start", "dev", "build", "test"}
        },
        "entrypoint": pkg.get("main"),
        "databases": sorted({DATABASES[d] for d in all_deps if d in DATABASES}),
        "auth_libraries": sorted(d for d in all_deps if d in AUTH_LIBS),
        "apps": apps,
        "primary_app": primary["path"] if primary else ".",
        "next_router": next_router,
        "has_docker_compose": any(
            (root / f).is_file() for f in ("docker-compose.yml", "compose.yaml", "compose.yml")
        ),
        "has_dockerfile": (root / "Dockerfile").is_file(),
    }


# --- discover_routes --------------------------------------------------------------------------

EXPRESS_ROUTE = re.compile(
    r"""\b(?P<obj>[A-Za-z_$][\w$]*)\.(?P<method>get|post|put|patch|delete|all)\(\s*
        (?P<q>['"`])(?P<path>/[^'"`]*)(?P=q)\s*,(?P<rest>[^\n]*)""",
    re.VERBOSE,
)
USE_MOUNT = re.compile(
    r"""\b[A-Za-z_$][\w$]*\.use\(\s*(?P<q>['"`])(?P<prefix>/[^'"`]*)(?P=q)\s*,\s*(?P<router>[A-Za-z_$][\w$]*)"""
)
IDENT = re.compile(r"[A-Za-z_$][\w$]*")
NEXT_HANDLER = re.compile(r"export\s+(?:async\s+)?function\s+(GET|POST|PUT|PATCH|DELETE)\b")


def _middlewares(rest: str) -> list[str]:
    """Identifiers passed between the path and the handler: `requireAuth, requireAdmin, (req`"""
    head = re.split(r"\(|\bfunction\b|\basync\b", rest, maxsplit=1)[0]
    return [m for m in IDENT.findall(head) if m not in {"req", "res", "next"}]


def _next_route_path(rel: Path) -> str:
    parts = list(rel.parts)
    if parts and parts[0] == "src":
        parts = parts[1:]
    if parts and parts[0] in {"app", "pages"}:
        parts = parts[1:]
    if parts and parts[-1].startswith(("route.", "index.")):
        parts = parts[:-1]
    elif parts:
        parts[-1] = parts[-1].rsplit(".", 1)[0]
    converted = [re.sub(r"^\[(\.\.\.)?(\w+)\]$", r":\2", p) for p in parts if not p.startswith("(")]
    return "/" + "/".join(converted)


# --- Python routes (D-041): Flask / FastAPI decorators, Django urls.py -------------------------

PY_DECORATOR_ROUTE = re.compile(
    r"^(?P<indent>[ \t]*)@(?P<obj>[A-Za-z_][\w.]*)\."
    r"(?P<kind>route|get|post|put|patch|delete|api_route)"
    r"\(\s*(?P<q>['\"])(?P<path>/[^'\"]*)(?P=q)(?P<rest>[^\n]*)",
    re.MULTILINE,
)
PY_METHODS = re.compile(r"methods\s*=\s*\[([^\]]*)\]")
DJANGO_PATH = re.compile(
    r"\b(?:re_)?path\(\s*r?(?P<q>['\"])(?P<path>[^'\"]*)(?P=q)\s*,\s*(?P<view>[\w.]+)"
)


def _py_param(path: str) -> str:
    """'/orders/<int:order_id>' or '/orders/{order_id}' -> '/orders/:order_id'."""
    path = re.sub(r"<(?:[a-z]+:)?(\w+)>", r":\1", path)
    return re.sub(r"\{(\w+)(?::[^}]*)?\}", r":\1", path)


def python_routes(text: str, rel: str) -> list[dict]:
    lines = text.splitlines()
    routes = []
    for match in PY_DECORATOR_ROUTE.finditer(text):
        line_no = text.count(chr(10), 0, match.start()) + 1
        if match["kind"] in {"route", "api_route"}:
            found = PY_METHODS.search(match["rest"])
            methods = (
                [m.strip(" '\"").upper() for m in found.group(1).split(",")] if found else ["GET"]
            )
        else:
            methods = [match["kind"].upper()]
        # decorators stacked on the same function (above and below the route decorator)
        # and FastAPI Depends(...) in its signature
        middlewares = []
        index = line_no - 2
        while index >= 0 and lines[index].lstrip().startswith("@"):
            middlewares.append(re.match(r"\s*@([\w.]+)", lines[index]).group(1).split(".")[-1])
            index -= 1
        for following in lines[line_no : line_no + 8]:
            stripped = following.lstrip()
            if stripped.startswith("@"):
                middlewares.append(re.match(r"\s*@([\w.]+)", following).group(1).split(".")[-1])
            elif stripped.startswith(("def ", "async def ")):
                middlewares += re.findall(r"Depends\(\s*([\w.]+)", following)
                break
        for method in methods:
            routes.append(
                {"method": method, "path": _py_param(match["path"]), "file": rel,
                 "line": line_no, "middlewares": middlewares, "framework": "python"}
            )
    if rel.endswith("urls.py"):
        for match in DJANGO_PATH.finditer(text):
            path = "/" + _py_param(match["path"]).lstrip("^").rstrip("$").lstrip("/")
            routes.append(
                {"method": "ANY", "path": path, "file": rel,
                 "line": text.count(chr(10), 0, match.start()) + 1,
                 "middlewares": [], "view": match["view"], "framework": "django"}
            )
    return routes


DJANGO_METHOD_DECORATOR = re.compile(
    r"@(?:require_(?P<one>GET|POST|safe)|require_http_methods\(\s*\[(?P<many>[^\]]*)\])"
)


def resolve_django_views(routes: list[dict], root: Path) -> None:
    """Point each Django URL pattern at its view function (D-043): findings live in views.py,
    not urls.py, so the route must carry the view's file and line, its decorators and its
    methods (Django patterns accept any method; `require_*` decorators narrow it)."""
    cache: dict[Path, str] = {}

    def text_of(path: Path) -> str:
        if path not in cache:
            cache[path] = path.read_text(encoding="utf-8", errors="replace")
        return cache[path]

    extra: list[dict] = []
    for route in routes:
        if route.get("framework") != "django" or not route.get("view"):
            continue
        parts = route["view"].split(".")
        name = parts[-1]
        if name in {"as_view", "include"}:
            continue
        module = parts[-2] if len(parts) > 1 else "views"
        urls_dir = (root / route["file"]).parent
        candidates = [urls_dir / f"{module}.py", *sorted(urls_dir.parent.glob(f"*/{module}.py")),
                      *sorted(urls_dir.glob(f"*/{module}.py"))]
        for candidate in candidates:
            if not candidate.is_file():
                continue
            text = text_of(candidate)
            match = re.search(rf"^def {re.escape(name)}\(", text, re.M)
            if match is None:
                continue
            lines = text.splitlines()
            line_no = text.count(chr(10), 0, match.start()) + 1
            decorators, index = [], line_no - 2
            while index >= 0 and lines[index].lstrip().startswith("@"):
                decorators.append(lines[index].strip())
                index -= 1
            route["declared_in"] = f"{route['file']}:{route['line']}"
            route["file"] = candidate.relative_to(root).as_posix()
            route["line"] = index + 2  # first decorator (or the def) of the view
            route["middlewares"] = [re.match(r"@([\w.]+)", d).group(1).split(".")[-1]
                                    for d in decorators]
            methods = ["GET"]
            for decorator in decorators:
                found = DJANGO_METHOD_DECORATOR.match(decorator)
                if found and found["one"]:
                    methods = ["GET"] if found["one"] in {"GET", "safe"} else ["POST"]
                elif found and found["many"]:
                    methods = [m.strip(" '\"").upper() for m in found["many"].split(",") if m]
            route["method"] = methods[0]
            extra += [{**route, "method": m} for m in methods[1:]]
            break
    routes.extend(extra)


@tool("discover_routes", NoArgs, needs_workspace=True)
def discover_routes(ctx: ToolContext, args: NoArgs) -> dict:
    assert ctx.workspace is not None
    root = ctx.workspace
    routes: list[dict] = []
    mounts: dict[str, str] = {}
    for path in _source_files(root):
        rel = relative_to_workspace(ctx, path)
        text = path.read_text(encoding="utf-8", errors="replace")
        for mount in USE_MOUNT.finditer(text):
            mounts[mount["router"]] = mount["prefix"].rstrip("/")
        rel_path = Path(rel)
        if rel_path.suffix == ".py":
            routes.extend(python_routes(text, rel))
            continue
        is_next_api = ("api" in rel_path.parts) and rel_path.parts[0] in {"app", "pages", "src"}
        if is_next_api and rel_path.name.startswith("route."):
            for match in NEXT_HANDLER.finditer(text):
                routes.append(
                    {
                        "method": match[1],
                        "path": _next_route_path(rel_path),
                        "file": rel,
                        "line": text.count("\n", 0, match.start()) + 1,
                        "middlewares": [],
                        "framework": "nextjs",
                    }
                )
            continue
        for match in EXPRESS_ROUTE.finditer(text):
            middlewares = _middlewares(match["rest"])
            routes.append(
                {
                    "method": match["method"].upper(),
                    "path": match["path"],
                    "router": match["obj"],
                    "file": rel,
                    "line": text.count("\n", 0, match.start()) + 1,
                    "middlewares": middlewares,
                    "framework": "express",
                }
            )
    resolve_django_views(routes, root)
    for route in routes:
        prefix = mounts.get(route.get("router", ""), "")
        if prefix and not route["path"].startswith(prefix):
            route["path"] = prefix + route["path"]
        route["params"] = re.findall(r":(\w+)", route["path"])
        route["auth_guarded"] = any(AUTH_MIDDLEWARE.search(m) for m in route["middlewares"])
        route["role_guarded"] = any(
            re.search(r"(?i)admin|role|permission|authori", m) for m in route["middlewares"]
        )
    routes.sort(key=lambda r: (r["file"], r["line"]))
    return {"routes": routes, "count": len(routes)}


# --- inspect_dependencies ---------------------------------------------------------------------


@tool("inspect_dependencies", NoArgs, needs_workspace=True)
def inspect_dependencies(ctx: ToolContext, args: NoArgs) -> dict:
    pkg = _package_json(ctx)
    lock_path = resolve_in_workspace(ctx, "package-lock.json")
    resolved: dict[str, str] = {}
    if lock_path.is_file():
        try:
            lock = json.loads(lock_path.read_text(encoding="utf-8"))
            for key, info in (lock.get("packages") or {}).items():
                if key.startswith("node_modules/") and key.count("node_modules/") == 1:
                    resolved[key.removeprefix("node_modules/")] = info.get("version", "")
        except json.JSONDecodeError:
            pass

    def listing(section: str) -> list[dict]:
        return [
            {"name": name, "spec": spec, "resolved": resolved.get(name)}
            for name, spec in sorted((pkg.get(section) or {}).items())
        ]

    return {
        "dependencies": listing("dependencies"),
        "dev_dependencies": listing("devDependencies"),
        "lockfile": "package-lock.json" if lock_path.is_file() else None,
        "total_resolved": len(resolved),
    }


# --- inspect_config ---------------------------------------------------------------------------

CONFIG_NAMES = re.compile(
    r"(?i)^(\.env(\..+)?|.*\.config\.(js|cjs|mjs|ts)|config\.(js|json|ya?ml)|"
    r"docker-compose\.ya?ml|compose\.ya?ml|dockerfile|tsconfig\.json|\.npmrc)$"
)
SENSITIVE_KEY = re.compile(r"(?i)(pass|secret|token|key|credential|private|auth)")


class InspectConfigArgs(ToolArgs):
    max_files: int = Field(default=30, ge=1, le=100)


def _mask_env(text: str) -> list[dict]:
    entries = []
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        entries.append(
            {
                "key": key.strip(),
                "has_value": bool(value.strip()),
                "sensitive": bool(SENSITIVE_KEY.search(key)),
            }
        )
    return entries


def _mask_json(value, depth=0):
    if depth > 5:
        return "…"
    if isinstance(value, dict):
        return {
            k: (
                "<redacted>"
                if SENSITIVE_KEY.search(k) and isinstance(v, (str, int))
                else _mask_json(v, depth + 1)
            )
            for k, v in value.items()
        }
    if isinstance(value, list):
        return [_mask_json(v, depth + 1) for v in value[:20]]
    return value


@tool("inspect_config", InspectConfigArgs, needs_workspace=True)
def inspect_config(ctx: ToolContext, args: InspectConfigArgs) -> dict:
    assert ctx.workspace is not None
    files = []
    for dirpath, dirnames, filenames in os.walk(ctx.workspace):
        dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS)
        for name in sorted(filenames):
            path = Path(dirpath) / name
            in_config_dir = Path(dirpath).name == "config" and path.suffix in {".json", ".js"}
            if not (CONFIG_NAMES.match(name) or in_config_dir) or path.is_symlink():
                continue
            rel = relative_to_workspace(ctx, path)
            entry: dict = {"file": rel}
            text = path.read_text(encoding="utf-8", errors="replace")[:50_000]
            if name.startswith(".env"):
                entry["env"] = _mask_env(text)
                entry["committed_env_file"] = not name.endswith((".example", ".sample"))
            elif path.suffix == ".json":
                try:
                    entry["json"] = _mask_json(json.loads(text))
                except json.JSONDecodeError:
                    entry["note"] = "invalid JSON"
            else:
                entry["lines"] = text.count("\n") + 1
                entry["mentions_secrets"] = bool(SENSITIVE_KEY.search(text))
            files.append(entry)
            if len(files) >= args.max_files:
                return {"files": files, "truncated": True}
    return {"files": files, "truncated": False}
