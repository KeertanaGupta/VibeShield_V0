"""Which app the sandbox runs for a finding, and with which settings (D-043).

A monorepo may have several backends (e.g. Django + FastAPI next to a React frontend). A
finding in any backend is validated and verified against *that* backend: the sandbox runs the
app that contains the finding's file. The project's top-level settings describe the default
(primary) app; `app_overrides[<folder>]` describes the others. Unset values fall back to the
inferred defaults (D-041), never to another app's start/build/setup commands.
"""

from __future__ import annotations

from pathlib import Path

RUNNABLE_ROLES = {"backend", "fullstack"}
APP_SPECIFIC = ("start_command", "build_command", "setup_commands")
DJANGO_HOSTS = {"DJANGO_ALLOWED_HOSTS": "*", "ALLOWED_HOSTS": "*"}


def default_root(apps: list[dict], config: dict) -> str:
    from scans.apps import primary_app

    if config.get("app_root"):
        return config["app_root"]
    primary = primary_app(apps)
    return primary["path"] if primary else "."


def target_root(apps: list[dict], config: dict, file_path: str | None) -> str:
    """The app folder to run: the backend containing `file_path`, else the default app."""
    from scans.apps import app_for_file

    fallback = default_root(apps, config)
    if not file_path:
        return fallback
    app = app_for_file(apps, file_path)
    if app and app.get("role") in RUNNABLE_ROLES:
        return app["path"]
    return fallback


def settings_for(
    config: dict, workspace: Path, file_path: str | None = None, routes: list[dict] | None = None
) -> dict:
    """Scan settings resolved for the app that should run for `file_path`.

    Order: the owner's settings (top level for the primary app, `app_overrides` for others),
    then everything left on its default is detected from the code (D-046)."""
    from sandbox import autodetect
    from scans.apps import detect_apps

    apps = detect_apps(workspace)
    root = target_root(apps, config, file_path)
    resolved = dict(config)
    resolved["test_accounts"] = dict(config.get("test_accounts") or {})
    if root != default_root(apps, config):
        # Another backend: the top-level settings describe the primary app.
        resolved.update(
            start_command=autodetect.DEFAULT_START,
            build_command="",
            setup_commands=[],
            app_port=autodetect.DEFAULT_PORT,
            test_accounts={
                **resolved["test_accounts"],
                "users": [],
                "login_path": autodetect.DEFAULT_LOGIN,
            },
        )
    override = (config.get("app_overrides") or {}).get(root) or {}
    for key, value in override.items():
        if value is None:
            continue
        if key == "env":
            resolved["env"] = {**(resolved.get("env") or {}), **value}
        else:
            resolved[key] = value
    resolved["app_root"] = root

    app = next((a for a in apps if a["path"] == root), None)
    if app is None:
        return resolved
    found = autodetect.detect(app, workspace, routes or [])
    resolved["detected"] = found
    if resolved.get("start_command") == autodetect.DEFAULT_START:
        resolved["start_command"] = found["start_command"]
    if not resolved.get("build_command"):
        resolved["build_command"] = found["build_command"]
    if not resolved.get("setup_commands"):
        resolved["setup_commands"] = found["setup_commands"]
    if resolved.get("app_port") == autodetect.DEFAULT_PORT:
        resolved["app_port"] = found["app_port"]
    resolved["services"] = list(
        dict.fromkeys([*(resolved.get("services") or []), *found["services"]])
    )
    if app.get("framework") == "django":
        resolved["env"] = {**DJANGO_HOSTS, **(resolved.get("env") or {})}

    accounts = resolved["test_accounts"]
    if not accounts.get("users"):
        # No test users configured: VibeShield creates two throwaway accounts itself.
        users = auto_users()
        accounts.update(
            users=users, auto_users=True, login_mode="auto", register_path=found["register_path"]
        )
        if found["login_path"] and accounts.get("login_path") in (None, autodetect.DEFAULT_LOGIN):
            accounts["login_path"] = found["login_path"]
        if app.get("framework") == "django":
            import json

            resolved["internal_setup"] = [django_users_command(users)]
            resolved["env"] = {**resolved["env"], "VS_TEST_USERS": json.dumps(users)}
    return resolved


def auto_users() -> list[dict]:
    """Two fresh test accounts per sandbox (never real credentials)."""
    import secrets

    return [
        {
            "username": name,
            "email": f"{name}@example.test",
            "password": f"Vs-{secrets.token_hex(8)}-aA1!",
            "role": "user",
        }
        for name in ("vs_alice", "vs_bob")
    ]


DJANGO_USERS = """
from django.contrib.auth import get_user_model
import json, os
User = get_user_model()
for u in json.loads(os.environ['VS_TEST_USERS']):
    ident = u['email'] if User.USERNAME_FIELD == 'email' else u['username']
    if not User.objects.filter(**{User.USERNAME_FIELD: ident}).exists():
        extra = {} if User.USERNAME_FIELD == 'email' else {'email': u['email']}
        User.objects.create_user(ident, password=u['password'], **extra)
"""


def django_users_command(users: list[dict]) -> list[str]:
    """argv run before the app starts (after migrate) that creates the test users through
    Django's own user model; the users arrive through an environment variable."""
    return ["python", "manage.py", "shell", "-c", DJANGO_USERS]
