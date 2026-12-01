"""Application tools (Feature 3) on the benchmark apps and on a small Next.js layout."""

import json
from pathlib import Path

import pytest
from django.utils import timezone

from agents.models import AgentTask, TaskType
from integrations.prepare import prepare_repository
from scans.workspace import repo_dir
from tools.executor import execute_tool

pytestmark = pytest.mark.django_db
BENCHMARKS = Path("/benchmarks")


def bench_task(scan, settings, app):
    if not (BENCHMARKS / app).is_dir():
        pytest.skip("benchmarks are not mounted")
    settings.BENCHMARKS_ROOT = BENCHMARKS
    repo = scan.repository
    repo.provider, repo.owner, repo.name = "local", "benchmarks", app
    repo.authorized_at = timezone.now()
    repo.save()
    prepare_repository(
        AgentTask.objects.create(scan=scan, type=TaskType.PREPARE_REPOSITORY, queue="scan_queue")
    )
    return AgentTask.objects.create(scan=scan, type=TaskType.MAP_APPLICATION, queue="scan_queue")


def call(task, name, **arguments):
    result = execute_tool(name, arguments, caller="mapper", agent_task=task)
    assert result.ok, result.error
    return result.output


def test_detect_framework_express(scan, settings):
    info = call(bench_task(scan, settings, "orders-idor"), "detect_framework")
    assert info["framework"] == "express" and info["framework_version"] == "5.3.0"
    assert info["scripts"]["start"] == "node src/server.js"
    assert info["has_docker_compose"] and info["language"] == "javascript"


def test_discover_routes_with_middleware(scan, settings):
    routes = call(bench_task(scan, settings, "admin-portal"), "discover_routes")["routes"]
    by_key = {(r["method"], r["path"]): r for r in routes}
    users = by_key[("GET", "/api/admin/users")]
    assert users["auth_guarded"] and not users["role_guarded"]
    assert users["middlewares"] == ["requireLogin"] and users["line"] == 43
    role = by_key[("POST", "/api/admin/users/:id/role")]
    assert role["role_guarded"] and role["params"] == ["id"]
    assert not by_key[("POST", "/api/login")]["auth_guarded"]


def test_inspect_dependencies(scan, settings):
    deps = call(bench_task(scan, settings, "orders-idor"), "inspect_dependencies")
    names = {d["name"]: d for d in deps["dependencies"]}
    assert names["lodash"]["resolved"] == "4.17.15"
    assert deps["lockfile"] == "package-lock.json"


def test_inspect_config_masks_secrets(scan, settings):
    config = call(bench_task(scan, settings, "admin-portal"), "inspect_config")
    mail = next(f for f in config["files"] if f["file"] == "config/mail.json")
    assert mail["json"]["smtpPassword"] == "<redacted>"
    assert mail["json"]["smtpHost"] == "smtp.example.test"
    assert "Xq7#v2" not in json.dumps(config)


def test_nextjs_app_router_routes(scan):
    root = repo_dir(scan.pk)
    (root / "app" / "api" / "orders" / "[id]").mkdir(parents=True)
    (root / "package.json").write_text(json.dumps({"dependencies": {"next": "16.0.0"}}))
    (root / "app" / "api" / "orders" / "[id]" / "route.ts").write_text(
        "export async function GET(req, { params }) { return Response.json({}) }\n"
        "export async function DELETE(req) { return new Response(null) }\n"
    )
    (root / ".env").write_text("DATABASE_URL=postgres://x\nNEXT_PUBLIC_SITE=example\n")
    task = AgentTask.objects.create(scan=scan, type=TaskType.MAP_APPLICATION, queue="scan_queue")
    assert call(task, "detect_framework")["next_router"] == "app"
    routes = call(task, "discover_routes")["routes"]
    assert [(r["method"], r["path"]) for r in routes] == [
        ("GET", "/api/orders/:id"),
        ("DELETE", "/api/orders/:id"),
    ]
    env = next(f for f in call(task, "inspect_config")["files"] if f["file"] == ".env")
    assert env["committed_env_file"] and env["env"][0] == {
        "key": "DATABASE_URL",
        "has_value": True,
        "sensitive": False,
    }
    assert "postgres://x" not in json.dumps(env)


def test_application_tools_are_mapper_only(scan, workspace):
    task = AgentTask.objects.create(scan=scan, type=TaskType.MAP_APPLICATION, queue="scan_queue")
    for caller in ["investigation", "validation", "remediation"]:
        assert (
            execute_tool("discover_routes", {}, caller=caller, agent_task=task).status == "denied"
        )
