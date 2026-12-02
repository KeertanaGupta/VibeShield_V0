"""Deterministic Python fixes (D-042) on the flask-tasks benchmark and small FastAPI/Django apps."""

import shutil
from pathlib import Path
from types import SimpleNamespace

import pytest

from agents.definitions.heuristic_fixes import suggest
from agents.definitions.python_fixes import (
    fix_python_object_level,
    fix_python_secret,
    fix_python_sql,
)

BENCH = Path("/benchmarks/flask-tasks")


def finding(category, file_path, start_line, route=""):
    return SimpleNamespace(
        category=category, file_path=file_path, start_line=start_line, route=route
    )


def apply(workspace: Path, suggestion: dict) -> str:
    for edit in suggestion["edits"]:
        path = workspace / edit["path"]
        text = path.read_text()
        assert text.count(edit["find"]) == 1, edit["find"]
        path.write_text(text.replace(edit["find"], edit["replace"], 1))
    return (workspace / suggestion["edits"][-1]["path"]).read_text()


def line_of(text: str, needle: str) -> int:
    return next(i for i, line in enumerate(text.splitlines(), 1) if needle in line)


@pytest.fixture()
def flask_app(tmp_path):
    if not BENCH.is_dir():
        pytest.skip("benchmarks are not mounted")
    shutil.copy(BENCH / "app.py", tmp_path / "app.py")
    return tmp_path


def test_flask_idor_gets_ownership_check(flask_app):
    text = (flask_app / "app.py").read_text()
    f = finding(
        "broken_access_control",
        "app.py",
        line_of(text, '@app.get("/api/tasks/<int'),
        "/api/tasks/:task_id",
    )
    fixed = apply(flask_app, suggest(f, flask_app))
    assert 'if row is None or row["user_id"] != g.user["id"]:' in fixed
    compile(fixed, "app.py", "exec")


def test_flask_sql_fstring_is_parameterised(flask_app):
    text = (flask_app / "app.py").read_text()
    f = finding("injection", "app.py", line_of(text, "db().execute(sql)"))
    fixed = apply(flask_app, fix_python_sql(f, flask_app))
    expected = 'sql = "SELECT id, title, details FROM tasks WHERE user_id = ? AND title LIKE ?"'
    assert expected in fixed
    assert """db().execute(sql, (g.user['id'], f"%{q}%",))""" in fixed
    compile(fixed, "app.py", "exec")


def test_flask_secret_moves_to_environment(flask_app):
    text = (flask_app / "app.py").read_text()
    f = finding("exposed_secret", "app.py", line_of(text, 'app.config["SECRET_KEY"]'))
    fixed = apply(flask_app, fix_python_secret(f, flask_app))
    assert 'app.config["SECRET_KEY"] = os.environ["SECRET_KEY"]' in fixed
    assert "c3VwZXI" not in fixed
    compile(fixed, "app.py", "exec")


def test_secret_fix_adds_import_os(tmp_path):
    (tmp_path / "settings.py").write_text(
        'from pathlib import Path\n\nSECRET_KEY = "django-insecure-abc123def456"\n'
    )
    f = finding("exposed_secret", "settings.py", 3)
    fixed = apply(tmp_path, fix_python_secret(f, tmp_path))
    assert fixed.startswith("import os\nfrom pathlib import Path")
    assert 'SECRET_KEY = os.environ["SECRET_KEY"]' in fixed


FASTAPI = """import sqlite3
from fastapi import Depends, FastAPI, HTTPException

app = FastAPI()


@app.get("/items/{item_id}")
def read_item(item_id: int, user: dict = Depends(get_current_user)):
    item = db.execute("SELECT * FROM items WHERE id = ?", (item_id,)).fetchone()
    if not item:
        raise HTTPException(status_code=404, detail="Not found")
    return dict(item)


def search(q: str):
    return db.execute(f"SELECT * FROM items WHERE name = '{q}'").fetchall()
"""


def test_fastapi_idor_uses_depends_user(tmp_path):
    (tmp_path / "main.py").write_text(FASTAPI.replace('user["id"]', "user"))
    f = finding("broken_access_control", "main.py", 7, "/items/:item_id")
    fixed = apply(tmp_path, fix_python_object_level(f, tmp_path))
    assert 'if not item or item["user_id"] != user.id:' in fixed


def test_inline_execute_fstring(tmp_path):
    (tmp_path / "main.py").write_text(FASTAPI)
    f = finding("injection", "main.py", 16)
    fixed = apply(tmp_path, fix_python_sql(f, tmp_path))
    assert """db.execute("SELECT * FROM items WHERE name = ?", (q,)).fetchall()""" in fixed


def test_django_get_object_or_404_filters_owner(tmp_path):
    (tmp_path / "orders").mkdir()
    (tmp_path / "orders" / "models.py").write_text(
        "from django.conf import settings\nfrom django.db import models\n\n\n"
        "class Order(models.Model):\n"
        "    owner = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.CASCADE)\n"
    )
    (tmp_path / "orders" / "views.py").write_text(
        "from django.shortcuts import get_object_or_404\n\n\n"
        "def order_detail(request, pk):\n"
        "    order = get_object_or_404(Order, pk=pk)\n"
        "    return JsonResponse({'id': order.pk})\n"
    )
    f = finding("broken_access_control", "orders/views.py", 5, "/api/orders/:pk/")
    fixed = apply(tmp_path, fix_python_object_level(f, tmp_path))
    assert "get_object_or_404(Order, pk=pk, owner=request.user)" in fixed


def test_requirements_dependency_upgrade(tmp_path):
    from agents.definitions.python_fixes import fix_requirements

    (tmp_path / "requirements.txt").write_text("flask==3.1.2\nPyYAML==5.3.1\n")
    f = finding("vulnerable_dependency", "requirements.txt", 2)
    fixed = apply(tmp_path, fix_requirements(f, tmp_path, "pyyaml", "5.4"))
    assert fixed == "flask==3.1.2\nPyYAML==5.4\n"


def test_patch_env_covers_python_lookups():
    from tools.impl.runtime import with_patch_env

    diff = '+app.config["SECRET_KEY"] = os.environ["SECRET_KEY"]\n+X = os.getenv("API_TOKEN")\n'
    env = with_patch_env({"env": {}}, diff)["env"]
    assert set(env) == {"SECRET_KEY", "API_TOKEN"}


def test_transitive_dependency_gets_a_constraint(tmp_path):
    from agents.definitions.python_fixes import fix_requirements

    (tmp_path / "requirements.txt").write_text("fastapi==0.115.6\npytest==8.4.2\n")
    f = finding("vulnerable_dependency", "ai/requirements.txt", 1)
    f.file_path = "requirements.txt"
    fixed = apply(tmp_path, fix_requirements(f, tmp_path, "certifi", "2026.10.18"))
    assert fixed == "fastapi==0.115.6\npytest==8.4.2\ncertifi>=2026.10.18\n"
