"""Runtime tools (design doc §11): start_sandbox, send_http_request, read_sandbox_logs,
stop_sandbox. Only the Validation and Test/Verification agents may use them.

`send_http_request` can only reach the sandbox started for the *same task*: the agent supplies
a path, the tool supplies the host. Test-user sessions are created on demand from the
project's test accounts (D-014) and injected with `as_user`.
"""

from __future__ import annotations

import json
import re
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any, Literal

from django.conf import settings
from pydantic import Field, field_validator

from sandbox.models import SandboxRun, SandboxStatus
from tools.registry import ToolArgs, ToolContext, ToolDenied, ToolError, tool

ALLOWED_HEADERS = {"content-type", "accept", "authorization", "cookie", "x-requested-with"}


def current_run(ctx: ToolContext) -> SandboxRun | None:
    if ctx.agent_task_id is None:
        return None
    return (
        SandboxRun.objects.filter(agent_task_id=ctx.agent_task_id, destroyed_at__isnull=True)
        .order_by("-id")
        .first()
    )


def _require_run(ctx: ToolContext) -> SandboxRun:
    run = current_run(ctx)
    if run is None or run.status != SandboxStatus.RUNNING:
        raise ToolDenied("no running sandbox for this task; call start_sandbox first")
    return run


def _scan_settings(ctx: ToolContext) -> dict:
    from agents.models import AgentTask
    from projects.scan_settings import normalize

    task = AgentTask.objects.select_related("scan__project").get(pk=ctx.agent_task_id)
    return normalize(task.scan.project.scan_settings)


# --- start_sandbox ----------------------------------------------------------------------------


class StartSandboxArgs(ToolArgs):
    workspace: Literal["repository", "patched"] = "repository"
    patch_id: int | None = None


@tool("start_sandbox", StartSandboxArgs, timeout_seconds=900)
def start_sandbox(ctx: ToolContext, args: StartSandboxArgs) -> dict:
    from remediation.models import Patch
    from sandbox import lifecycle
    from scans.workspace import patched_dir, repo_dir

    existing = current_run(ctx)
    if existing and existing.status == SandboxStatus.RUNNING:
        return _describe(existing)
    if ctx.scan_id is None or ctx.agent_task_id is None:
        raise ToolDenied("start_sandbox needs a scan task")
    scan_settings = _scan_settings(ctx)
    if scan_settings["start_mode"] != "npm":
        raise ToolError("compose start mode is not supported yet (D-024)")
    if args.workspace == "repository":
        workspace, patch = repo_dir(ctx.scan_id), None
    else:
        patch = Patch.objects.filter(pk=args.patch_id, finding_id=ctx.finding_id).first()
        if patch is None:
            raise ToolDenied("patch_id must be a patch of this task's finding")
        workspace = patched_dir(ctx.scan_id, patch.pk)
    if not workspace.is_dir():
        raise ToolError(f"workspace not prepared: {args.workspace}")
    # Run the backend that contains the finding (monorepos with several backends, D-043).
    from findings.models import Finding
    from sandbox.targets import settings_for
    from scans.models import Scan

    finding = Finding.objects.filter(pk=ctx.finding_id).first() if ctx.finding_id else None
    routes = (
        (Scan.objects.filter(pk=ctx.scan_id).values_list("app_map", flat=True).first()) or {}
    ).get("routes", [])
    scan_settings = settings_for(
        scan_settings, workspace, finding.file_path if finding else None, routes
    )
    run = SandboxRun.objects.create(
        scan_id=ctx.scan_id,
        finding_id=ctx.finding_id,
        agent_task_id=ctx.agent_task_id,
        patch=patch,
        purpose="validation" if patch is None else "regression",
    )
    try:
        if patch is not None:
            scan_settings = with_patch_env(scan_settings, patch.diff)
        lifecycle.start(run, workspace, config=scan_settings)
    except lifecycle.SandboxError as exc:
        raise ToolError(f"sandbox failed to start: {str(exc)[:1500]}") from exc
    accounts = scan_settings.get("test_accounts") or {}
    if accounts.get("auto_users"):
        register_auto_users(run, accounts, scan_settings)
    return _describe(run)


def register_auto_users(run: SandboxRun, accounts: dict, scan_settings: dict) -> None:
    """Create VibeShield's two throwaway test accounts through the app's own sign-up route
    (D-046). Django apps already got them from the user model during setup. Accounts that
    could not be created are dropped, so validation knows it has no users to log in as."""
    from scans.apps import detect_apps

    workspace = Path(run.workspace_ref)
    apps = {a["path"]: a for a in detect_apps(workspace)}
    app = apps.get(scan_settings.get("app_root") or ".", {})
    created, attempts = [], []
    if app.get("framework") == "django":
        created = list(accounts["users"])
    elif accounts.get("register_path"):
        for user in accounts["users"]:
            fields = {
                "username": user["username"],
                "email": user["email"],
                "password": user["password"],
                "name": user["username"],
                "confirmPassword": user["password"],
                "password2": user["password"],
            }
            for body, content_type in (
                (json.dumps(fields).encode(), "application/json"),
                (urllib.parse.urlencode(fields).encode(), "application/x-www-form-urlencoded"),
            ):
                try:
                    response = _http(
                        run.runtime["base_url"],
                        "POST",
                        accounts["register_path"],
                        {"content-type": content_type, "accept": "application/json"},
                        body,
                    )
                except ToolError:
                    response = {"status": 0}
                attempts.append({"user": user["username"], "status": response["status"]})
                if 200 <= response["status"] < 400:
                    created.append(user)
                    break
    stored = {**accounts, "users": created}
    run.runtime = {
        **run.runtime,
        "test_accounts": stored,
        "auto_users": {
            "created": [u["username"] for u in created],
            "attempts": attempts,
            "register_path": accounts.get("register_path", ""),
        },
    }
    run.save(update_fields=["runtime"])


def with_patch_env(scan_settings: dict, diff: str) -> dict:
    """A fix that moves a secret to the environment needs a value to run: give every
    environment variable the patch newly reads a random *test* value (like a real deployment
    would set it). Values the owner configured are kept."""
    import re
    import secrets

    added = "\n".join(line for line in diff.splitlines() if line.startswith("+"))
    names = set(re.findall(r"process\.env\.([A-Za-z_][A-Za-z0-9_]*)", added))
    names |= set(re.findall(r"process\.env\[['\"]([A-Za-z_][A-Za-z0-9_]*)['\"]\]", added))
    # Python (D-042): os.environ["X"], os.environ.get("X"), os.getenv("X")
    names |= set(
        re.findall(
            r"os\.(?:environ\[|environ\.get\(|getenv\()\s*['\"]([A-Za-z_][A-Za-z0-9_]*)['\"]",
            added,
        )
    )
    env = dict(scan_settings.get("env") or {})
    for name in sorted(names - set(env)):
        env[name] = f"vibeshield-test-{secrets.token_urlsafe(16)}"
    return {**scan_settings, "env": env}


def _describe(run: SandboxRun) -> dict:
    return {
        "sandbox_run_id": run.pk,
        "status": run.status,
        "workspace": "patched" if run.patch_id else "repository",
        "patch_id": run.patch_id,
        "limits": run.limits,
        "network": run.network,
    }


# --- send_http_request ------------------------------------------------------------------------


class HttpArgs(ToolArgs):
    method: Literal["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"] = "GET"
    path: str = Field(min_length=1, max_length=2000, pattern=r"^/[^\r\n]*$")
    headers: dict[str, str] = Field(default_factory=dict, max_length=10)
    json_body: Any = Field(default=None, alias="json")
    body: str | None = Field(default=None, max_length=20_000)
    as_user: str | None = Field(default=None, max_length=100)

    @field_validator("headers")
    @classmethod
    def safe_headers(cls, headers: dict[str, str]) -> dict[str, str]:
        clean = {}
        for name, value in headers.items():
            lower = name.lower()
            if lower not in ALLOWED_HEADERS and not lower.startswith("x-"):
                raise ValueError(f"header {name!r} is not allowed")
            if any(c in name + value for c in "\r\n") or len(value) > 4000:
                raise ValueError(f"invalid value for header {name!r}")
            clean[lower] = value
        return clean


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """Return 3xx responses as-is: a login's Set-Cookie and an exploit's real status matter."""

    def redirect_request(self, *args, **kwargs):
        return None


_opener = urllib.request.build_opener(_NoRedirect)


def _http(base_url: str, method: str, path: str, headers: dict, data: bytes | None) -> dict:
    request = urllib.request.Request(base_url + path, data=data, method=method, headers=headers)
    started = time.monotonic()
    try:
        with _opener.open(request, timeout=settings.SANDBOX_HTTP_TIMEOUT) as resp:
            status, raw_headers, raw = resp.status, resp.headers, resp.read()
    except urllib.error.HTTPError as exc:
        status, raw_headers, raw = exc.code, exc.headers, exc.read()
    except (urllib.error.URLError, TimeoutError, ConnectionError) as exc:
        raise ToolError(f"request to sandbox failed: {exc}") from exc
    limit = settings.SANDBOX_HTTP_MAX_BODY
    text = raw[:limit].decode(errors="replace")
    keep = {
        k.lower(): v
        for k, v in (raw_headers.items() if raw_headers else [])
        if k.lower() in {"content-type", "location", "www-authenticate"}
    }
    cookies = raw_headers.get_all("Set-Cookie") if raw_headers is not None else None
    return {
        "status": status,
        "headers": keep,
        "body": text,
        "truncated": len(raw) > limit,
        "elapsed_ms": int((time.monotonic() - started) * 1000),
        "set_cookies": list(cookies or []),  # internal: never returned to agents
    }


def _dig(data: Any, dotted: str) -> Any:
    for part in dotted.split("."):
        if not isinstance(data, dict):
            return None
        data = data.get(part)
    return data


CSRF_COOKIES = ("csrftoken", "XSRF-TOKEN", "csrf_token", "_csrf")
CSRF_INPUT = re.compile(
    r"<input[^>]*name=[\"'](?P<name>csrfmiddlewaretoken|_csrf|csrf_token|authenticity_token)"
    r"[\"'][^>]*>"
)
INPUT_VALUE = re.compile(r"value=[\"']([^\"']+)[\"']")


def _cookie_jar(set_cookies: list[str]) -> dict[str, str]:
    jar = {}
    for raw in set_cookies:
        pair = raw.split(";", 1)[0].strip()
        if "=" in pair:
            name, value = pair.split("=", 1)
            jar[name.strip()] = value.strip()
    return jar


def _csrf_from(jar: dict[str, str], body: str) -> tuple[str | None, str]:
    """(token, form field name) from a CSRF cookie or a hidden form input (Django, Rails,
    Express csurf, Laravel)."""
    field = "csrfmiddlewaretoken"
    match = CSRF_INPUT.search(body or "")
    if match:
        field = match["name"]
        value = INPUT_VALUE.search(match.group(0))
        if value:
            return value.group(1), field
    for name in CSRF_COOKIES:
        if name in jar:
            return jar[name], field
    return None, field


def session_header(ctx: ToolContext, run: SandboxRun, username: str) -> tuple[str, str]:
    """(header, value) that authenticates `username`: a bearer token or a session cookie.

    Cookie logins first GET the login page to pick up a CSRF token (Django, D-043), send it
    with the login, and keep the post-login token for later unsafe requests."""
    sessions = run.runtime.get("sessions", {})
    if username in sessions:
        stored = sessions[username]
        return tuple(stored) if isinstance(stored, list) else ("authorization", stored)
    accounts = run.runtime.get("test_accounts") or _scan_settings(ctx)["test_accounts"]
    user = next((u for u in accounts["users"] if u["username"] == username), None)
    if user is None:
        raise ToolDenied(f"{username!r} is not a configured test account")
    if accounts.get("login_mode") == "auto":
        header, csrf_token = _auto_login(run, accounts, user)
        csrf = run.runtime.get("csrf", {})
        if csrf_token:
            csrf = {**csrf, username: csrf_token}
        run.runtime = {
            **run.runtime,
            "sessions": {**sessions, username: list(header)},
            "csrf": csrf,
        }
        run.save(update_fields=["runtime"])
        return header
    fields = {
        accounts["username_field"]: user["username"],
        accounts["password_field"]: user["password"],
    }
    base, login_path = run.runtime["base_url"], accounts["login_path"]
    jar: dict[str, str] = {}
    headers = {"accept": "application/json"}
    if accounts["login_mode"] == "cookie":
        try:
            page = _http(base, "GET", login_path, {"accept": "text/html,application/json"}, None)
        except ToolError:
            page = {"set_cookies": [], "body": ""}
        jar = _cookie_jar(page["set_cookies"])
        token, field = _csrf_from(jar, page["body"])
        if token:
            headers.update(
                {
                    "x-csrftoken": token,
                    "x-xsrf-token": token,
                    "x-csrf-token": token,
                    "referer": base + login_path,
                }
            )
            if accounts["login_format"] == "form":
                fields[field] = token
        if jar:
            headers["cookie"] = "; ".join(f"{k}={v}" for k, v in jar.items())
    if accounts["login_format"] == "form":
        body = urllib.parse.urlencode(fields).encode()
        headers["content-type"] = "application/x-www-form-urlencoded"
    else:
        body = json.dumps(fields).encode()
        headers["content-type"] = "application/json"
    response = _http(base, "POST", login_path, headers, body)
    if response["status"] >= 400:
        raise ToolError(f"login as {username} failed with {response['status']}")
    csrf = run.runtime.get("csrf", {})
    if accounts["login_mode"] == "cookie":
        new = _cookie_jar(response["set_cookies"])
        if not new:
            raise ToolError("login response did not set a session cookie")
        jar.update(new)
        header = ("cookie", "; ".join(f"{k}={v}" for k, v in jar.items()))
        token, _ = _csrf_from(jar, "")
        if token:
            csrf = {**csrf, username: token}
    else:
        try:
            token = _dig(json.loads(response["body"]), accounts["token_field"])
        except json.JSONDecodeError:
            token = None
        if not token:
            raise ToolError(f"login response has no {accounts['token_field']!r} field")
        header = ("authorization", f"{accounts['scheme']} {token}")
    run.runtime = {**run.runtime, "sessions": {**sessions, username: list(header)}, "csrf": csrf}
    run.save(update_fields=["runtime"])
    return header


TOKEN_KEYS = (
    "token",
    "access_token",
    "accessToken",
    "jwt",
    "id_token",
    "idToken",
    "authToken",
    "auth_token",
    "data.token",
    "data.access_token",
    "data.accessToken",
    "user.token",
)


def _find_token(body: str) -> str | None:
    try:
        data = json.loads(body)
    except (json.JSONDecodeError, TypeError):
        return None
    for key in TOKEN_KEYS:
        value = _dig(data, key)
        if isinstance(value, str) and len(value) >= 6:
            return value
    return None


def _auto_login(run: SandboxRun, accounts: dict, user: dict) -> tuple[tuple[str, str], str | None]:
    """Log in without being told how (D-046): send the user's username *and* email with the
    password as JSON, then as a form (with any CSRF token from the login page); accept a
    bearer token from the JSON response or a new session cookie. Returns (header, csrf)."""
    base, login_path = run.runtime["base_url"], accounts["login_path"]
    identities = [{"username": user["username"], "email": user.get("email", user["username"])}]
    if user.get("email"):
        identities.append({"username": user["email"]})  # e-mail based user models
    for identity in identities:
        for form in (False, True):
            try:
                page = _http(
                    base, "GET", login_path, {"accept": "text/html,application/json"}, None
                )
            except ToolError:
                page = {"set_cookies": [], "body": ""}
            jar = _cookie_jar(page.get("set_cookies") or [])
            csrf, field = _csrf_from(jar, page.get("body") or "")
            fields = {**identity, "password": user["password"]}
            headers = {"accept": "application/json"}
            if csrf:
                headers.update(
                    {
                        "x-csrftoken": csrf,
                        "x-xsrf-token": csrf,
                        "x-csrf-token": csrf,
                        "referer": base + login_path,
                    }
                )
                fields[field] = csrf
            if jar:
                headers["cookie"] = "; ".join(f"{k}={v}" for k, v in jar.items())
            if form:
                body = urllib.parse.urlencode(fields).encode()
                headers["content-type"] = "application/x-www-form-urlencoded"
            else:
                body = json.dumps(fields).encode()
                headers["content-type"] = "application/json"
            try:
                response = _http(base, "POST", login_path, headers, body)
            except ToolError:
                continue
            if response["status"] >= 400:
                continue
            token = _find_token(response.get("body"))
            if token:
                return ("authorization", f"Bearer {token}"), None
            new = _cookie_jar(response.get("set_cookies") or [])
            if any(name not in CSRF_COOKIES for name in new):
                jar.update(new)
                rotated, _ = _csrf_from(jar, "")
                return ("cookie", "; ".join(f"{k}={v}" for k, v in jar.items())), rotated
    raise ToolError(f"could not log in as {user['username']} at {login_path}")


@tool("send_http_request", HttpArgs, timeout_seconds=60)
def send_http_request(ctx: ToolContext, args: HttpArgs) -> dict:
    run = _require_run(ctx)
    headers = {"accept": "application/json", **args.headers}
    data = None
    if args.json_body is not None:
        data = json.dumps(args.json_body).encode()
        headers.setdefault("content-type", "application/json")
    elif args.body is not None:
        data = args.body.encode()
    if args.as_user:
        name, value = session_header(ctx, run, args.as_user)
        if name not in args.headers:
            headers[name] = value
        token = run.runtime.get("csrf", {}).get(args.as_user)
        if token and args.method not in {"GET", "HEAD", "OPTIONS"}:
            for header in ("x-csrftoken", "x-xsrf-token", "x-csrf-token"):
                headers.setdefault(header, token)
            headers.setdefault("referer", run.runtime["base_url"] + "/")
    response = _http(run.runtime["base_url"], args.method, args.path, headers, data)
    response.pop("set_cookies", None)
    shown = dict(headers)
    for name in ("x-csrftoken", "x-xsrf-token", "x-csrf-token"):
        if name in shown and name not in args.headers:
            shown[name] = "<csrf token>"
    for name in ("authorization", "cookie"):
        if args.as_user and name in shown and name not in args.headers:
            shown[name] = f"<session of {args.as_user}>"
    return {
        "request": {
            "method": args.method,
            "path": args.path,
            "as_user": args.as_user,
            "headers": shown,
            "json": args.json_body,
            "body": args.body,
        },
        "response": response,
    }


# --- read_sandbox_logs / stop_sandbox ---------------------------------------------------------


class LogsArgs(ToolArgs):
    tail: int = Field(default=100, ge=1, le=500)


@tool("read_sandbox_logs", LogsArgs, timeout_seconds=30)
def read_sandbox_logs(ctx: ToolContext, args: LogsArgs) -> dict:
    from sandbox.lifecycle import docker_client

    run = _require_run(ctx)
    container = docker_client().containers.get(run.runtime["container"])
    return {"logs": container.logs(tail=args.tail).decode(errors="replace")[-20_000:]}


class NoArgs(ToolArgs):
    pass


@tool("stop_sandbox", NoArgs, timeout_seconds=120)
def stop_sandbox(ctx: ToolContext, args: NoArgs) -> dict:
    from sandbox.lifecycle import destroy

    run = current_run(ctx)
    if run is None:
        return {"stopped": False, "note": "no sandbox for this task"}
    destroy(run)
    return {"stopped": True, "sandbox_run_id": run.pk}
