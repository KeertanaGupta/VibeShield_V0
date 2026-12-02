"""Smoke tests: every model can be created and the Scan/Finding-centred graph links up."""

import pytest
from django.apps import apps
from django.db import IntegrityError, transaction

from agents.models import Agent, AgentRun, AgentTask, TaskType
from findings.models import Evidence, Finding
from integrations.models import PullRequest
from projects.models import Project, Repository, User
from remediation.models import Approval, Patch, TestRun
from sandbox.models import SandboxRun
from scans.models import CodeChunk, Scan
from tools.models import Tool, ToolExecution

EXPECTED_MODELS = {
    "projects": {"User", "Project", "Repository"},
    "scans": {"Scan", "CodeChunk"},
    "agents": {"Agent", "AgentTask", "AgentRun", "StateTransition"},
    "findings": {"Finding", "Evidence", "SecurityRule"},
    "tools": {"Tool", "ToolExecution"},
    "sandbox": {"SandboxRun"},
    "remediation": {"Patch", "TestRun", "Approval"},
    "integrations": {"PullRequest"},
}


def test_all_18_models_exist_in_their_apps():
    # 16 from design doc §9 + CodeChunk (D-021) + StateTransition (D-029)
    for app_label, names in EXPECTED_MODELS.items():
        actual = {m.__name__ for m in apps.get_app_config(app_label).get_models()}
        assert actual == names, app_label
    assert sum(len(n) for n in EXPECTED_MODELS.values()) == 19


@pytest.fixture
def graph(db):
    user = User.objects.create_user("keertana", password="test-only-password-123")
    project = Project.objects.create(owner=user, name="orders-app")
    repo = Repository.objects.create(
        project=project,
        owner="example",
        name="orders-app",
        clone_url="https://github.com/example/orders-app.git",
    )
    scan = Scan.objects.create(project=project, repository=repo, created_by=user)
    finding = Finding.objects.create(
        scan=scan,
        category="broken_access_control",
        title="IDOR on GET /api/orders/{id}",
        severity="high",
        confidence=0.6,
        route="/api/orders/{id}",
        http_method="GET",
        owasp_category="A01:2021",
        cwe_id="CWE-639",
        source="semgrep",
    )
    # Agents and tools are synced from the code registry after migrate.
    agent = Agent.objects.get(key="validation")
    tool = Tool.objects.get(name="send_http_request")
    task = AgentTask.objects.create(
        scan=scan,
        finding=finding,
        agent=agent,
        type=TaskType.VALIDATE_FINDING,
        queue="validation_queue",
        input={"endpoint": "/api/orders/{id}", "method": "GET"},
        constraints={"sandbox_only": True, "max_attempts": 3},
    )
    run = AgentRun.objects.create(task=task, attempt_no=1, llm_provider="mock")
    execution = ToolExecution.objects.create(
        tool=tool,
        tool_name=tool.name,
        agent_task=task,
        agent_run=run,
        caller="validation",
        status="succeeded",
    )
    Evidence.objects.create(
        finding=finding,
        kind="http_exchange",
        supports="for",
        content={"status": 200},
        produced_by=task,
        tool_execution=execution,
    )
    patch = Patch.objects.create(finding=finding, version=1, diff="--- a\n+++ b\n")
    sandbox_run = SandboxRun.objects.create(
        scan=scan, finding=finding, agent_task=task, purpose="validation", patch=patch
    )
    TestRun.objects.create(
        finding=finding,
        patch=patch,
        sandbox_run=sandbox_run,
        kind="security_regression",
        passed=True,
        summary={"exploit": {"before": 200, "after": 403}},
    )
    approval = Approval.objects.create(
        finding=finding, patch=patch, reviewer=user, decision="approved"
    )
    PullRequest.objects.create(
        finding=finding, patch=patch, approval=approval, branch_name="vibeshield/fix-1"
    )
    return {"scan": scan, "finding": finding, "task": task}


def test_scan_and_finding_graph(graph):
    scan, finding = graph["scan"], graph["finding"]
    assert scan.status == "queued"
    assert finding.status == "candidate"
    assert list(scan.findings.all()) == [finding]
    assert finding.tasks.count() == 1
    assert finding.evidence.count() == 1
    assert finding.sandbox_runs.count() == 1
    assert finding.patches.count() == 1
    assert finding.test_runs.get().summary["exploit"]["after"] == 403
    assert finding.pull_requests.get().approval.decision == "approved"
    assert graph["task"].agent.allowed_tools.filter(name="send_http_request").exists()


def test_task_defaults_match_decisions(graph):
    task = graph["task"]
    assert task.status == "queued"
    assert task.max_attempts == 3  # D-018
    assert task.timeout_seconds > 0
    assert task.error is None and task.started_at is None


def test_confidence_must_be_between_0_and_1(graph):
    with pytest.raises(IntegrityError), transaction.atomic():
        Finding.objects.create(
            scan=graph["scan"],
            category="injection",
            title="bad",
            severity="low",
            confidence=1.5,
            source="llm",
        )


def test_patch_versions_are_unique_per_finding(graph):
    with pytest.raises(IntegrityError), transaction.atomic():
        Patch.objects.create(finding=graph["finding"], version=1, diff="")


def test_audit_record_survives_task_deletion(graph):
    graph["task"].delete()
    execution = ToolExecution.objects.get()
    assert execution.agent_task is None
    assert execution.caller == "validation"


def test_codechunk_vector_search_orders_by_cosine_distance(graph):
    from pgvector.django import CosineDistance

    def vec(hot: int) -> list[float]:
        v = [0.0] * 768
        v[hot] = 1.0
        return v

    scan = graph["scan"]
    near = CodeChunk.objects.create(
        scan=scan,
        file_path="routes/orders.js",
        start_line=1,
        end_line=20,
        content_hash="a",
        content="router.get('/api/orders/:id')",
        embedding=vec(0),
    )
    CodeChunk.objects.create(
        scan=scan,
        file_path="README.md",
        start_line=1,
        end_line=5,
        content_hash="b",
        content="# readme",
        embedding=vec(1),
    )
    best = CodeChunk.objects.order_by(CosineDistance("embedding", vec(0))).first()
    assert best == near
