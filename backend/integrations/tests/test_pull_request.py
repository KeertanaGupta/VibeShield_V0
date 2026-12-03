"""Human approval and pull requests (Feature 10) — test data only, fake GitHub."""

import pytest
from django.utils import timezone
from rest_framework.test import APIClient

from agents import orchestrator
from agents.models import AgentTask, TaskType
from integrations import github as github_module
from integrations.models import PullRequest
from integrations.pull_request import create_pull_request, pr_body
from projects.models import User
from remediation.models import Approval, Patch
from scans.workspace import patched_dir
from tools.executor import execute_tool
from tools.impl import github as github_tools

pytestmark = pytest.mark.django_db


@pytest.fixture
def fixed_finding(scan, finding):
    """A finding verified fixed, with a tested patch and a HUMAN_REVIEW gate waiting."""
    orchestrator.transition(scan, "running", reason="test setup")
    orchestrator.transition(scan, "awaiting_review", reason="test setup")
    for status in ("investigating", "validating", "confirmed", "patching", "testing", "fixed"):
        orchestrator.transition(finding, status, reason="test setup")
    Patch.objects.create(
        finding=finding,
        version=1,
        status="tested_ok",
        files_changed=["src/app.js"],
        diff="--- a/src/app.js\n+++ b/src/app.js\n+ownership check\n",
        rationale="Return 403 unless the order belongs to the user.",
    )
    AgentTask.objects.create(
        scan=scan, finding=finding, type=TaskType.HUMAN_REVIEW, queue="", status="waiting_approval"
    )
    return finding


@pytest.fixture(autouse=True)
def no_celery(monkeypatch):
    queued = []
    monkeypatch.setattr(orchestrator, "_enqueue", lambda task, countdown=0: queued.append(task))
    return queued


@pytest.fixture
def client(user):
    c = APIClient()
    c.force_authenticate(user)
    return c


# --- review API -------------------------------------------------------------------------------


def test_finding_detail_includes_proof_and_review_state(client, fixed_finding):
    body = client.get(f"/api/findings/{fixed_finding.pk}/").json()
    assert body["review_pending"] is True
    assert body["patches"][0]["status"] == "tested_ok"
    assert {"exploit_request", "status_before", "status_after"} <= set(body["proof"])


def test_approve_creates_pull_request_task(client, fixed_finding, no_celery):
    response = client.post(
        f"/api/findings/{fixed_finding.pk}/review/",
        {"decision": "approved", "comment": "ship it"},
        format="json",
    )
    assert response.status_code == 201, response.content
    assert response.json()["status"] == "approved"
    assert [t.type for t in no_celery] == ["CREATE_PULL_REQUEST"]
    approval = Approval.objects.get()
    assert approval.decision == "approved" and approval.comment == "ship it"


def test_reject_opens_nothing(client, fixed_finding, no_celery):
    response = client.post(
        f"/api/findings/{fixed_finding.pk}/review/", {"decision": "rejected"}, format="json"
    )
    assert response.json()["status"] == "patch_rejected"
    assert no_celery == []


def test_review_requires_a_fixed_finding(client, finding):
    response = client.post(
        f"/api/findings/{finding.pk}/review/", {"decision": "approved"}, format="json"
    )
    assert response.status_code == 400


def test_only_the_owner_can_review(fixed_finding):
    other = User.objects.create_user("mallory", password="test-only-password-456")
    c = APIClient()
    c.force_authenticate(other)
    assert (
        c.post(
            f"/api/findings/{fixed_finding.pk}/review/", {"decision": "approved"}, format="json"
        ).status_code
        == 404
    )


def test_invalid_decision(client, fixed_finding):
    assert (
        client.post(
            f"/api/findings/{fixed_finding.pk}/review/", {"decision": "yolo"}, format="json"
        ).status_code
        == 400
    )


# --- CREATE_PULL_REQUEST ----------------------------------------------------------------------


def approve(finding, user):
    orchestrator.record_review(finding, user, "approved", "looks good")
    return AgentTask.objects.get(finding=finding, type=TaskType.CREATE_PULL_REQUEST)


def test_local_benchmark_exports_the_patch(fixed_finding, user, scan):
    repo = scan.repository
    repo.provider, repo.authorized_at = "local", timezone.now()
    repo.save()
    task = approve(fixed_finding, user)
    result = create_pull_request(task)
    assert result.output["mode"] == "export"
    assert "ownership check" in open(result.output["exported_patch"]).read()
    assert PullRequest.objects.get().status == "exported"


class FakeGitHub:
    created = []

    def create_pull_request(self, owner, name, *, head, base, title, body):
        self.created.append(
            {"owner": owner, "head": head, "base": base, "title": title, "body": body}
        )
        return {"number": 7, "html_url": f"https://github.com/{owner}/{name}/pull/7"}


@pytest.fixture
def github_repo(scan, fixed_finding, monkeypatch, settings):
    repo = scan.repository
    repo.authorized_at = timezone.now()
    repo.save()
    workspace = patched_dir(scan.pk, fixed_finding.patches.get().pk)
    workspace.mkdir(parents=True)
    import subprocess

    subprocess.run(["git", "init", "-q", str(workspace)], check=True)
    (workspace / "app.js").write_text("fixed\n")
    pushes = []
    monkeypatch.setattr(github_tools, "push_branch", lambda ws, branch, **kw: pushes.append(branch))
    FakeGitHub.created = []
    github_module.set_client_factory(FakeGitHub)
    yield pushes
    github_module.set_client_factory(github_module.TokenGitHubClient)


def test_github_pull_request_after_approval(fixed_finding, user, github_repo):
    task = approve(fixed_finding, user)
    result = create_pull_request(task)
    assert result.output["url"].endswith("/pull/7")
    assert github_repo == [f"vibeshield/fix-f{fixed_finding.pk}-v1"]
    created = FakeGitHub.created[0]
    assert created["base"] == "main" and created["head"] == github_repo[0]
    assert (
        "A01:2021" in created["body"]
        and "approved in VibeShield by **keertana**" in created["body"]
    )
    pr = PullRequest.objects.get()
    assert pr.status == "opened" and pr.number == 7 and pr.approval.decision == "approved"


def test_github_tools_refuse_without_approval(fixed_finding, github_repo, scan):
    task = AgentTask.objects.create(
        scan=scan, finding=fixed_finding, type=TaskType.CREATE_PULL_REQUEST, queue="q"
    )
    patch = fixed_finding.patches.get()
    args = {"patch_id": patch.pk, "branch": "vibeshield/fix-x", "commit_message": "fix things"}
    result = execute_tool("create_branch", args, caller="system", agent_task=task)
    assert result.status == "denied" and "Approval" in result.error["message"]
    assert github_repo == []


def test_approval_of_another_patch_does_not_count(fixed_finding, user, github_repo, scan):
    old = Patch.objects.create(finding=fixed_finding, version=2, status="tested_ok", diff="x")
    Approval.objects.create(finding=fixed_finding, patch=old, reviewer=user, decision="approved")
    task = AgentTask.objects.create(
        scan=scan, finding=fixed_finding, type=TaskType.CREATE_PULL_REQUEST, queue="q"
    )
    patch_v1 = fixed_finding.patches.get(version=1)
    args = {"patch_id": patch_v1.pk, "branch": "vibeshield/fix-x", "commit_message": "fix things"}
    assert execute_tool("create_branch", args, caller="system", agent_task=task).status == "denied"


def test_untested_patch_cannot_be_pushed(fixed_finding, user, github_repo):
    task = approve(fixed_finding, user)
    Patch.objects.update(status="tested_failed")
    with pytest.raises(RuntimeError):
        create_pull_request(task)
    assert github_repo == []
    assert PullRequest.objects.get().status == "failed"


def test_handler_refuses_without_approval(fixed_finding, scan):
    from agents.handlers import NonRetryableError

    task = AgentTask.objects.create(
        scan=scan,
        finding=fixed_finding,
        type=TaskType.CREATE_PULL_REQUEST,
        queue="q",
        input={"approval_id": 999},
    )
    with pytest.raises(NonRetryableError):
        create_pull_request(task)


def test_pr_body_warns_to_rotate_secrets(fixed_finding, user):
    fixed_finding.category = "exposed_secret"
    approval = Approval.objects.create(
        finding=fixed_finding, patch=fixed_finding.patches.get(), reviewer=user, decision="approved"
    )
    assert "rotate it" in pr_body(fixed_finding, fixed_finding.patches.get(), approval)
