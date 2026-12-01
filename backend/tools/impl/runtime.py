"""Runtime tools (design doc §11): start_sandbox, send_http_request, read_sandbox_logs,
stop_sandbox. Only the Validation and Test/Verification agents may use them.

`send_http_request` can only reach the sandbox started for the *same task*: the agent supplies
a path, the tool supplies the host. Test-user sessions are created on demand from the
project's test accounts (D-014) and injected with `as_user`.
"""

from __future__ import annotations

import json
import time
import urllib.error
import urllib.request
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
    run = SandboxRun.objects.create(
        scan_id=ctx.scan_id,
        finding_id=ctx.finding_id,
        agent_task_id=ctx.agent_task_id,
        patch=patch,
        purpose="validation" if patch is None else "regression",
    )
    try:
        lifecycle.start(
            run,
            workspace,
            start_command=lifecycle.sandbox_command(scan_settings["start_command"]),
            port=scan_settings["app_port"],
            health_path=scan_settings["health_path"],
        )
    except lifecycle.SandboxError as exc:
        raise ToolError(f"sandbox failed to start: {str(exc)[:1500]}") from exc
    return _describe(run)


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


def _http(base_url: str, method: str, path: str, headers: dict, data: bytes | None) -> dict:
    request = urllib.request.Request(base_url + path, data=data, method=method, headers=headers)
    started = time.monotonic()
    try:
        with urllib.request.urlopen(request, timeout=settings.SANDBOX_HTTP_TIMEOUT) as resp:  # noqa: S310
            status, resp_headers, raw = resp.status, dict(resp.headers), resp.read()
    except urllib.error.HTTPError as exc:
        status, resp_headers, raw = exc.code, dict(exc.headers or {}), exc.read()
    except (urllib.error.URLError, TimeoutError, ConnectionError) as exc:
        raise ToolError(f"request to sandbox failed: {exc}") from exc
    limit = settings.SANDBOX_HTTP_MAX_BODY
    text = raw[:limit].decode(errors="replace")
    keep = {
        k.lower(): v
        for k, v in resp_headers.items()
        if k.lower() in {"content-type", "location", "www-authenticate"}
    }
    return {
        "status": status,
        "headers": keep,
        "body": text,
        "truncated": len(raw) > limit,
        "elapsed_ms": int((time.monotonic() - started) * 1000),
    }


def _dig(data: Any, dotted: str) -> Any:
    for part in dotted.split("."):
        if not isinstance(data, dict):
            return None
        data = data.get(part)
    return data


def session_token(ctx: ToolContext, run: SandboxRun, username: str) -> str:
    sessions = run.runtime.get("sessions", {})
    if username in sessions:
        return sessions[username]
    accounts = _scan_settings(ctx)["test_accounts"]
    user = next((u for u in accounts["users"] if u["username"] == username), None)
    if user is None:
        raise ToolDenied(f"{username!r} is not a configured test account")
    response = _http(
        run.runtime["base_url"],
        "POST",
        accounts["login_path"],
        {"content-type": "application/json", "accept": "application/json"},
        json.dumps({"username": user["username"], "password": user["password"]}).encode(),
    )
    if response["status"] >= 400:
        raise ToolError(f"login as {username} failed with {response['status']}")
    try:
        token = _dig(json.loads(response["body"]), accounts["token_field"])
    except json.JSONDecodeError:
        token = None
    if not token:
        raise ToolError(f"login response has no {accounts['token_field']!r} field")
    token = f"{accounts['scheme']} {token}"
    run.runtime = {**run.runtime, "sessions": {**sessions, username: token}}
    run.save(update_fields=["runtime"])
    return token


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
    if args.as_user and "authorization" not in headers:
        headers["authorization"] = session_token(ctx, run, args.as_user)
    response = _http(run.runtime["base_url"], args.method, args.path, headers, data)
    shown = dict(headers)
    if args.as_user and "authorization" not in args.headers:
        shown["authorization"] = f"<session of {args.as_user}>"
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
