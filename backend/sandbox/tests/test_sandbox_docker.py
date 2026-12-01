"""Real-Docker sandbox tests (marker `sandbox`). Run them where Docker is reachable:

docker compose exec worker-sandbox pytest -m sandbox
"""

import os
import shutil
from pathlib import Path

import pytest
from django.utils import timezone

from agents.models import AgentTask, TaskType
from integrations.prepare import prepare_repository
from sandbox.models import SandboxRun
from tools.executor import execute_tool

pytestmark = [
    pytest.mark.sandbox,
    pytest.mark.django_db(transaction=True),
    pytest.mark.skipif(not os.environ.get("DOCKER_HOST"), reason="no Docker access here"),
]


@pytest.fixture
def benchmark_scan(scan, settings):
    if not Path("/benchmarks/orders-idor").is_dir():
        pytest.skip("benchmarks are not mounted")
    settings.BENCHMARKS_ROOT = Path("/benchmarks")
    settings.WORKSPACES_ROOT = Path("/workspaces/test-sandbox")
    repo = scan.repository
    repo.provider, repo.owner, repo.name = "local", "benchmarks", "orders-idor"
    repo.authorized_at = timezone.now()
    repo.save()
    scan.project.scan_settings = {
        "test_accounts": {
            "users": [
                {"username": "alice", "password": "alice-test-pass"},
                {"username": "bob", "password": "bob-test-pass"},
            ]
        }
    }
    scan.project.save()
    prepare_repository(
        AgentTask.objects.create(scan=scan, type=TaskType.PREPARE_REPOSITORY, queue="scan_queue")
    )
    yield scan
    shutil.rmtree(settings.WORKSPACES_ROOT, ignore_errors=True)


def test_real_sandbox_reproduces_idor_and_cleans_up(benchmark_scan, finding):
    from agents.definitions.validation import validate_finding
    from sandbox.lifecycle import docker_client

    task = AgentTask.objects.create(
        scan=benchmark_scan,
        finding=finding,
        type=TaskType.VALIDATE_FINDING,
        queue="validation_queue",
        attempt=1,
    )
    result = validate_finding(task)
    assert result.output["outcome"] == "confirmed"
    run = SandboxRun.objects.get(agent_task=task)
    assert run.destroyed_at is not None and run.network == "vibeshield_sandbox_run"
    client = docker_client()
    label = f"vibeshield.sandbox_run={run.pk}"
    assert client.containers.list(all=True, filters={"label": label}) == []
    assert client.images.list(filters={"label": label}) == []


def test_requests_cannot_leave_the_sandbox(benchmark_scan):
    task = AgentTask.objects.create(
        scan=benchmark_scan, type=TaskType.VALIDATE_FINDING, queue="validation_queue", attempt=1
    )
    try:
        assert execute_tool("start_sandbox", {}, caller="validation", agent_task=task).ok
        denied = execute_tool(
            "send_http_request", {"path": "@example.com/"}, caller="validation", agent_task=task
        )
        assert denied.status == "denied"
        ok = execute_tool("send_http_request", {"path": "/"}, caller="validation", agent_task=task)
        assert ok.ok and ok.output["response"]["status"] == 200
    finally:
        execute_tool("stop_sandbox", {}, caller="validation", agent_task=task)
