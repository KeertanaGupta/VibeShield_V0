"""Find the applications inside a repository (monorepo support, D-039).

A repository may hold one app at the root or several (e.g. `frontend/` + `backend/`, npm
workspaces). Each app is a directory with a manifest. Its *role* decides how VibeShield uses
it: the backend is what the sandbox runs and attacks; frontend code is scanned statically and
built/tested when a fix touches it.
"""

from __future__ import annotations

import json
import os
from pathlib import Path

SKIP_DIRS = {
    "node_modules",
    ".git",
    ".next",
    "dist",
    "build",
    "coverage",
    ".turbo",
    "vendor",
    "venv",
    ".venv",
    "__pycache__",
    "target",
}
MAX_DEPTH = 3

BACKEND_DEPS = {
    "express",
    "fastify",
    "koa",
    "@nestjs/core",
    "hono",
    "@hapi/hapi",
    "restify",
    "@trpc/server",
    "apollo-server",
    "@apollo/server",
    "graphql-yoga",
}
FRONTEND_DEPS = {
    "react",
    "react-dom",
    "vue",
    "@angular/core",
    "svelte",
    "solid-js",
    "preact",
    "vite",
    "@vitejs/plugin-react",
}
FULLSTACK_DEPS = {"next", "nuxt", "@sveltejs/kit", "@remix-run/node", "astro"}


def _role(deps: set[str], scripts: dict) -> str:
    if deps & FULLSTACK_DEPS:
        return "fullstack"
    if deps & BACKEND_DEPS:
        return "backend"
    if deps & FRONTEND_DEPS:
        return "frontend"
    start = scripts.get("start", "")
    return "backend" if start.startswith("node ") else "library"


def _framework(deps: set[str]) -> str:
    for dep, name in (
        ("next", "nextjs"),
        ("nuxt", "nuxt"),
        ("@sveltejs/kit", "sveltekit"),
        ("@nestjs/core", "nestjs"),
        ("fastify", "fastify"),
        ("koa", "koa"),
        ("hono", "hono"),
        ("express", "express"),
        ("@angular/core", "angular"),
        ("vue", "vue"),
        ("svelte", "svelte"),
        ("react", "react"),
    ):
        if dep in deps:
            return name
    return "unknown"


def detect_apps(root: Path) -> list[dict]:
    """Every Node app (package.json) up to MAX_DEPTH levels below `root`."""
    apps: list[dict] = []
    root = root.resolve()
    for dirpath, dirnames, filenames in os.walk(root):
        rel = Path(dirpath).resolve().relative_to(root)
        dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS)
        if len(rel.parts) >= MAX_DEPTH:
            dirnames[:] = []
        if "package.json" not in filenames:
            continue
        try:
            pkg = json.loads((Path(dirpath) / "package.json").read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            continue
        deps = set(pkg.get("dependencies") or {}) | set(pkg.get("devDependencies") or {})
        scripts = pkg.get("scripts") or {}
        path = rel.as_posix() if rel.parts else "."
        is_workspace_root = bool(pkg.get("workspaces")) and path == "."
        apps.append(
            {
                "path": path,
                "name": pkg.get("name") or (rel.name if rel.parts else "root"),
                "language": "typescript"
                if (Path(dirpath) / "tsconfig.json").is_file()
                else "javascript",
                "framework": _framework(deps),
                "role": "workspace" if is_workspace_root else _role(deps, scripts),
                "scripts": {
                    k: v
                    for k, v in scripts.items()
                    if k in {"start", "dev", "build", "test", "migrate", "seed"}
                },
                "has_lockfile": (Path(dirpath) / "package-lock.json").is_file(),
            }
        )
    return apps


def primary_app(apps: list[dict]) -> dict | None:
    """The app the sandbox runs: a backend (or full-stack app) — that is where the API is."""
    for role in ("backend", "fullstack"):
        candidates = [a for a in apps if a["role"] == role]
        if candidates:
            return sorted(candidates, key=lambda a: (a["path"].count("/"), a["path"]))[0]
    return apps[0] if apps else None


def app_for_file(apps: list[dict], file_path: str) -> dict | None:
    """The innermost app that contains `file_path` (relative to the repository root)."""
    best = None
    for app in apps:
        prefix = "" if app["path"] == "." else app["path"].rstrip("/") + "/"
        if file_path.startswith(prefix) and (best is None or len(prefix) > len(best[0])):
            best = (prefix, app)
    return best[1] if best else None
