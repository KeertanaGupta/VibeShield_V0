"""Multi-backend monorepos, setup in the app container, Ollama stand-in, Django support (D-043)."""

import json
from pathlib import Path

import pytest

from projects.scan_settings import normalize
from sandbox.lifecycle import service_env, with_setup, with_stubs
from sandbox.targets import settings_for

BENCH = Path("/benchmarks/ai-workspace")


def write(path: Path, text: str = "") -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text)


@pytest.fixture()
def monorepo(tmp_path):
    write(tmp_path / "ai" / "requirements.txt", "fastapi\nuvicorn\n")
    write(tmp_path / "ai" / "main.py")
    write(tmp_path / "web" / "manage.py")
    write(tmp_path / "web" / "requirements.txt", "Django>=5.2\n")
    write(tmp_path / "frontend" / "package.json", '{"dependencies": {"react": "19"}}')
    return tmp_path


def test_finding_in_second_backend_runs_that_backend(monorepo):
    config = normalize(
        {
            "start_command": "uvicorn main:app --host 0.0.0.0 --port 8000",
            "setup_commands": ["python seed.py"],
            "app_overrides": {"web": {"app_port": 8001, "env": {"FOO": "bar"}}},
        }
    )
    primary = settings_for(config, monorepo, "ai/main.py")
    assert primary["app_root"] == "ai" and primary["start_command"].startswith("uvicorn")
    web = settings_for(config, monorepo, "web/orders/views.py")
    assert web["app_root"] == "web" and web["app_port"] == 8001
    assert web["start_command"] == "npm start"  # -> inferred Django runserver, not uvicorn
    assert web["setup_commands"] == ["python manage.py migrate --noinput"]
    assert web["env"]["FOO"] == "bar" and web["env"]["DJANGO_ALLOWED_HOSTS"] == "*"


def test_frontend_or_unknown_files_use_the_primary_app(monorepo):
    config = normalize({})
    assert settings_for(config, monorepo, "frontend/src/App.jsx")["app_root"] == "ai"
    assert settings_for(config, monorepo, None)["app_root"] == "ai"


def test_override_test_accounts_replace_the_defaults(monorepo):
    users = [{"username": "a", "password": "p"}, {"username": "b", "password": "q"}]
    config = normalize(
        {
            "app_overrides": {
                "web": {
                    "test_accounts": {
                        "login_path": "/accounts/login/",
                        "login_mode": "cookie",
                        "users": users,
                    }
                }
            }
        }
    )
    web = settings_for(config, monorepo, "web/orders/views.py")
    assert web["test_accounts"]["login_mode"] == "cookie"
    assert not web["test_accounts"].get("auto_users") and "internal_setup" not in web
    ai = settings_for(config, monorepo, "ai/main.py")["test_accounts"]
    assert ai["login_mode"] == "auto" and ai["auto_users"]  # nothing configured: automatic


def test_zero_config_detects_everything(tmp_path):
    write(
        tmp_path / "package.json",
        json.dumps(
            {
                "scripts": {
                    "start": "node dist/server.js",
                    "build": "tsc",
                    "migrate": "knex migrate",
                },
                "dependencies": {"express": "5", "pg": "8", "ioredis": "5"},
            }
        ),
    )
    write(tmp_path / "src" / "server.ts", "app.listen(process.env.PORT || 4100)\n")
    routes = [
        {"method": "POST", "path": "/api/auth/signup", "file": "src/server.ts"},
        {"method": "POST", "path": "/api/auth/login", "file": "src/server.ts"},
    ]
    resolved = settings_for(normalize({}), tmp_path, "src/server.ts", routes)
    assert resolved["build_command"] == "npm run build"
    assert resolved["setup_commands"] == ["npm run migrate"]
    assert resolved["services"] == ["postgres", "redis"]
    assert resolved["app_port"] == 4100
    accounts = resolved["test_accounts"]
    assert accounts["login_path"] == "/api/auth/login"
    assert accounts["register_path"] == "/api/auth/signup"
    assert [u["username"] for u in accounts["users"]] == ["vs_alice", "vs_bob"]


def test_django_auto_users_are_created_in_setup(monorepo):
    write(
        monorepo / "web" / "config" / "urls.py",
        'urlpatterns = [path("accounts/", include("django.contrib.auth.urls"))]\n',
    )
    resolved = settings_for(normalize({}), monorepo, "web/orders/views.py")
    assert resolved["setup_commands"] == ["python manage.py migrate --noinput"]
    assert resolved["internal_setup"][0][:4] == ["python", "manage.py", "shell", "-c"]
    assert "VS_TEST_USERS" in resolved["env"]
    assert resolved["test_accounts"]["login_path"] == "/accounts/login/"
    argv = with_setup(["python", "manage.py", "runserver"], resolved)
    assert "create_user" in argv[2] and argv[2].startswith("set -e; python manage.py migrate")


def test_auto_login_finds_token_or_cookie(scan, monkeypatch):
    from sandbox.models import SandboxRun as Run
    from tools.impl import runtime

    run = Run.objects.create(
        scan=scan, purpose="validation", status="running", runtime={"base_url": "http://sbx"}
    )
    user = {"username": "vs_alice", "email": "vs_alice@example.test", "password": "pw"}
    accounts = {"login_path": "/login", "login_mode": "auto", "users": [user]}
    sent = []

    def fake(base, method, path, headers, data):
        sent.append((method, headers.get("content-type"), data))
        if method == "GET":
            return {"status": 404, "body": "", "set_cookies": []}
        if headers["content-type"] == "application/json":
            return {"status": 415, "body": "", "set_cookies": []}  # form only
        return {
            "status": 200,
            "body": '{"data": {"accessToken": "abcdefgh123"}}',
            "set_cookies": [],
        }

    monkeypatch.setattr(runtime, "_http", fake)
    header, csrf = runtime._auto_login(run, accounts, user)
    assert header == ("authorization", "Bearer abcdefgh123") and csrf is None
    assert b"email=vs_alice%40example.test" in sent[-1][2]

    def cookie_app(base, method, path, headers, data):
        if method == "GET":
            return {"status": 200, "body": "", "set_cookies": ["csrftoken=t1; Path=/"]}
        return {
            "status": 302,
            "body": "",
            "set_cookies": ["csrftoken=t2; Path=/", "sessionid=s9; HttpOnly"],
        }

    monkeypatch.setattr(runtime, "_http", cookie_app)
    header, csrf = runtime._auto_login(run, accounts, user)
    assert header == ("cookie", "csrftoken=t2; sessionid=s9") and csrf == "t2"


def test_override_keys_are_validated():
    with pytest.raises(ValueError):
        normalize({"app_overrides": {"../etc": {}}})
    with pytest.raises(ValueError):
        normalize({"app_overrides": {"web": {"start_command": "a && b"}}})


def test_setup_runs_in_the_app_container_before_start():
    argv = with_setup(
        ["python", "manage.py", "runserver"],
        {"setup_commands": ["python manage.py migrate --noinput", "python seed.py 'a b'"]},
    )
    assert argv[:2] == ["sh", "-c"]
    assert argv[2] == (
        "set -e; python manage.py migrate --noinput; python seed.py 'a b'; exec \"$@\""
    )
    assert argv[3:] == ["vibeshield-setup", "python", "manage.py", "runserver"]
    assert with_setup(["npm", "start"], {}) == ["npm", "start"]


def test_ollama_stand_in_wraps_commands_and_sets_env(monorepo):
    argv = with_stubs(["uvicorn", "main:app"], ["ollama"])
    assert "/opt/vibeshield/ollama_stub.py" in argv[2] and argv[-2:] == ["uvicorn", "main:app"]
    assert with_stubs(["npm", "start"], ["postgres"]) == ["npm", "start"]
    env = service_env(type("Run", (), {"pk": 1})(), ["ollama"])
    assert env["OLLAMA_HOST"] == "http://127.0.0.1:11434"


def test_python_test_command_prefers_djangos_runner(tmp_path):
    from tools.impl.testing import _python_counts, _python_test_command

    write(tmp_path / "manage.py")
    write(tmp_path / "orders" / "tests.py", "from django.test import TestCase\n")
    assert _python_test_command(tmp_path)[:3] == ["python", "manage.py", "test"]
    write(tmp_path / "pytest.ini", "[pytest]\nDJANGO_SETTINGS_MODULE = config.settings\n")
    assert _python_test_command(tmp_path)[:3] == ["python", "-m", "pytest"]
    assert _python_counts("Ran 4 tests in 0.1s\n\nFAILED (failures=1)") == {
        "pass": 3,
        "fail": 1,
        "tests": 4,
    }
    assert _python_counts("5 passed, 1 warning") == {"pass": 5, "fail": 0, "tests": 5}


def test_csrf_token_is_found_in_cookie_or_form():
    from tools.impl.runtime import _cookie_jar, _csrf_from

    jar = _cookie_jar(["csrftoken=abc123; Path=/; SameSite=Lax", "sessionid=x; HttpOnly"])
    assert jar == {"csrftoken": "abc123", "sessionid": "x"}
    assert _csrf_from(jar, "") == ("abc123", "csrfmiddlewaretoken")
    form = '<input type="hidden" name="csrfmiddlewaretoken" value="formtoken">'
    assert _csrf_from({}, form) == ("formtoken", "csrfmiddlewaretoken")
    assert _csrf_from({}, "<form></form>") == (None, "csrfmiddlewaretoken")


@pytest.mark.django_db
def test_django_routes_point_at_their_views(scan):
    if not BENCH.is_dir():
        pytest.skip("benchmarks are not mounted")
    from tools.impl.application import python_routes, resolve_django_views

    rel = "web/config/urls.py"
    routes = python_routes((BENCH / rel).read_text(), rel)
    resolve_django_views(routes, BENCH)
    detail = next(r for r in routes if r["path"] == "/api/orders/:pk/")
    assert detail["file"] == "web/orders/views.py" and detail["method"] == "GET"
    assert detail["middlewares"] == ["api_login_required"]
    assert detail["declared_in"].startswith("web/config/urls.py:")


def test_ai_workspace_apps_are_detected():
    if not BENCH.is_dir():
        pytest.skip("benchmarks are not mounted")
    from scans.apps import detect_apps

    apps = {a["path"]: (a["framework"], a["role"]) for a in detect_apps(BENCH)}
    assert apps == {
        "ai": ("fastapi", "backend"),
        "web": ("django", "backend"),
        "frontend": ("react", "frontend"),
    }
