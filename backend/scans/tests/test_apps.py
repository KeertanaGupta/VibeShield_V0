"""Monorepo support (D-039): detecting apps and using them."""

import json
from pathlib import Path

import pytest

from scans.apps import app_for_file, detect_apps, primary_app

BENCH = Path("/benchmarks")


def write_pkg(path: Path, **pkg):
    path.mkdir(parents=True, exist_ok=True)
    (path / "package.json").write_text(json.dumps(pkg))


def test_detects_frontend_and_backend(tmp_path):
    write_pkg(
        tmp_path / "backend",
        name="api",
        dependencies={"express": "5"},
        scripts={"start": "node src/server.js", "test": "node --test"},
    )
    write_pkg(
        tmp_path / "frontend",
        name="web",
        dependencies={"react": "19"},
        devDependencies={"vite": "7"},
        scripts={"build": "vite build"},
    )
    write_pkg(tmp_path / "frontend" / "node_modules" / "x", name="ignored")
    apps = {a["path"]: a for a in detect_apps(tmp_path)}
    assert set(apps) == {"backend", "frontend"}
    assert apps["backend"]["role"] == "backend" and apps["backend"]["framework"] == "express"
    assert apps["frontend"]["role"] == "frontend" and apps["frontend"]["framework"] == "react"
    assert primary_app(list(apps.values()))["path"] == "backend"


def test_workspace_root_and_fullstack(tmp_path):
    write_pkg(tmp_path, name="mono", workspaces=["apps/*"])
    write_pkg(tmp_path / "apps" / "site", dependencies={"next": "16"})
    apps = {a["path"]: a for a in detect_apps(tmp_path)}
    assert apps["."]["role"] == "workspace"
    assert apps["apps/site"]["role"] == "fullstack"
    assert primary_app(list(apps.values()))["path"] == "apps/site"


def test_single_app_repo(tmp_path):
    write_pkg(tmp_path, dependencies={"express": "5"})
    assert primary_app(detect_apps(tmp_path))["path"] == "."


def test_app_for_file_picks_innermost():
    apps = [
        {"path": ".", "role": "workspace"},
        {"path": "frontend", "role": "frontend"},
        {"path": "backend", "role": "backend"},
    ]
    assert app_for_file(apps, "frontend/src/App.jsx")["path"] == "frontend"
    assert app_for_file(apps, "backend/src/app.js")["path"] == "backend"
    assert app_for_file(apps, "README.md")["path"] == "."


def test_install_script_covers_every_app(tmp_path):
    from sandbox.lifecycle import install_script

    write_pkg(tmp_path / "backend", dependencies={"express": "5"})
    (tmp_path / "backend" / "package-lock.json").write_text("{}")
    write_pkg(tmp_path / "frontend", dependencies={"react": "19"})
    script = install_script(detect_apps(tmp_path), tmp_path)
    assert "(cd /app/backend && (npm ci" in script
    assert "(cd /app/frontend && (npm install" in script


def test_install_script_uses_workspace_root_once(tmp_path):
    from sandbox.lifecycle import install_script

    write_pkg(tmp_path, workspaces=["apps/*"])
    write_pkg(tmp_path / "apps" / "api", dependencies={"express": "5"})
    script = install_script(detect_apps(tmp_path), tmp_path)
    assert script.count("npm") == 1 and "/app &&" in script.replace("(cd /app ", "/app ")


@pytest.mark.django_db
def test_frontend_findings_are_confirmed_statically(scan):
    from agents.orchestrator import needs_runtime_validation
    from findings.models import Finding

    scan.app_map = {
        "framework": {
            "apps": [
                {"path": "frontend", "role": "frontend"},
                {"path": "backend", "role": "backend"},
            ]
        }
    }
    scan.save()
    xss = Finding.objects.create(
        scan=scan,
        category="injection",
        title="xss",
        severity="medium",
        source="semgrep",
        file_path="frontend/src/App.jsx",
    )
    sqli = Finding.objects.create(
        scan=scan,
        category="injection",
        title="sqli",
        severity="high",
        source="semgrep",
        file_path="backend/src/app.js",
        route="/api/x",
    )
    assert needs_runtime_validation(xss) is False
    assert needs_runtime_validation(sqli) is True


@pytest.mark.django_db
def test_affected_apps_for_tests(scan):
    from agents.definitions.test_verification import affected_apps
    from remediation.models import Patch
    from sandbox.models import SandboxRun

    run = SandboxRun(
        runtime={
            "app_root": "backend",
            "apps": [
                {"path": "backend", "role": "backend"},
                {"path": "frontend", "role": "frontend"},
            ],
        }
    )
    assert affected_apps(run, Patch(files_changed=["frontend/src/App.jsx"])) == [
        "backend",
        "frontend",
    ]
    assert affected_apps(run, Patch(files_changed=["backend/src/app.js"])) == ["backend"]


def test_fullstack_benchmark_is_detected():
    if not (BENCH / "fullstack-notes").is_dir():
        pytest.skip("benchmarks are not mounted")
    apps = {a["path"]: a["role"] for a in detect_apps(BENCH / "fullstack-notes")}
    assert apps == {"backend": "backend", "frontend": "frontend"}
