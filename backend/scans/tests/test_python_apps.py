"""Python language adapter (D-041): detection, sandbox install/start, routes and tests."""

from pathlib import Path

import pytest

from sandbox.lifecycle import (
    SandboxError,
    app_path_env,
    default_start_command,
    install_script,
    resolve_apps,
)
from scans.apps import detect_apps, primary_app
from tools.impl.application import python_routes

BENCH = Path("/benchmarks")


def write(path: Path, text: str = "") -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text)


def test_detects_flask_backend_next_to_react_frontend(tmp_path):
    write(tmp_path / "api" / "requirements.txt", "Flask==3.1\nrequests\n")
    write(tmp_path / "web" / "package.json", '{"dependencies": {"react": "19"}}')
    apps = {a["path"]: a for a in detect_apps(tmp_path)}
    assert apps["api"]["runtime"] == "python" and apps["api"]["framework"] == "flask"
    assert apps["api"]["role"] == "backend" and apps["web"]["role"] == "frontend"
    assert primary_app(list(apps.values()))["path"] == "api"


@pytest.mark.parametrize(
    ("files", "framework"),
    [
        ({"manage.py": "", "requirements.txt": "Django>=5"}, "django"),
        ({"pyproject.toml": 'dependencies = ["fastapi", "uvicorn"]'}, "fastapi"),
        ({"requirements.txt": "click\n"}, "unknown"),
    ],
)
def test_python_frameworks(tmp_path, files, framework):
    for name, text in files.items():
        write(tmp_path / name, text)
    (app,) = detect_apps(tmp_path)
    assert app["framework"] == framework
    assert app["role"] == ("library" if framework == "unknown" else "backend")


def test_python_install_and_path(tmp_path):
    write(tmp_path / "requirements.txt", "flask\n")
    apps = detect_apps(tmp_path)
    script = install_script(apps, tmp_path)
    assert (
        script == "(cd /app && python -m venv .venv && .venv/bin/pip install --no-cache-dir "
        "--disable-pip-version-check -q -r requirements.txt)"
    )
    env = app_path_env(apps, ".")
    assert env["VIRTUAL_ENV"] == "/app/.venv" and env["PATH"].startswith("/app/.venv/bin:")
    assert app_path_env([{"path": ".", "runtime": "node"}], ".") == {}


def test_default_start_commands(tmp_path):
    config = {"start_command": "npm start", "app_port": 8000}
    write(tmp_path / "main.py")

    def start(framework=None, runtime="python", cfg=config):
        app = {"path": ".", "runtime": runtime, "framework": framework}
        return default_start_command(app, cfg, tmp_path)

    assert start("fastapi") == "uvicorn main:app --host 0.0.0.0 --port 8000"
    assert start("django").startswith("python manage.py runserver 0.0.0.0:8000")
    assert start("flask") == "flask --app main run --host 0.0.0.0 --port 8000"
    assert start(cfg={**config, "start_command": "gunicorn app:app"}) == "gunicorn app:app"
    assert start(runtime="node") == "npm start"


def test_app_root_may_be_a_python_app(tmp_path):
    write(tmp_path / "service" / "requirements.txt", "flask\n")
    assert resolve_apps(tmp_path, {"app_root": "service"})[1] == "service"
    with pytest.raises(SandboxError):
        resolve_apps(tmp_path, {"app_root": "nope"})


def test_python_routes_flask_fastapi_django():
    flask_src = (
        "@app.route('/api/tasks/<int:task_id>', methods=['GET', 'DELETE'])\n"
        "@login_required\n"
        "def task(task_id):\n    pass\n"
    )
    routes = {(r["method"], r["path"]) for r in python_routes(flask_src, "app.py")}
    assert routes == {("GET", "/api/tasks/:task_id"), ("DELETE", "/api/tasks/:task_id")}
    fastapi_src = (
        "@router.get('/items/{item_id}')\n"
        "def item(item_id, user=Depends(get_current_user)):\n    pass\n"
    )
    (route,) = python_routes(fastapi_src, "main.py")
    assert route["path"] == "/items/:item_id" and route["method"] == "GET"
    django_src = "urlpatterns = [path('api/orders/<int:pk>/', views.order)]\n"
    assert python_routes(django_src, "urls.py")[0]["path"] == "/api/orders/:pk/"


def test_flask_benchmark_is_detected():
    if not (BENCH / "flask-tasks").is_dir():
        pytest.skip("benchmarks are not mounted")
    (app,) = detect_apps(BENCH / "flask-tasks")
    assert (app["path"], app["framework"], app["runtime"]) == (".", "flask", "python")
    routes = {
        (r["method"], r["path"])
        for r in python_routes((BENCH / "flask-tasks" / "app.py").read_text(), "app.py")
    }
    assert ("GET", "/api/tasks/:task_id") in routes and ("POST", "/api/login") in routes
