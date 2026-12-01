"""Scan lifecycle API (Feature 13)."""

import pytest
from django.utils import timezone
from rest_framework.test import APIClient

from agents import orchestrator
from projects.models import Project, Repository, User

pytestmark = pytest.mark.django_db


@pytest.fixture(autouse=True)
def no_celery(monkeypatch):
    monkeypatch.setattr(orchestrator, "_enqueue", lambda task, countdown=0: None)


@pytest.fixture
def client(user):
    c = APIClient()
    c.force_authenticate(user)
    return c


@pytest.fixture
def authorized(project):
    project.repository.authorized_at = timezone.now()
    project.repository.save()
    return project


def test_requires_authentication():
    assert APIClient().get("/api/scans/").status_code == 403


def test_create_scan_starts_pipeline(client, authorized):
    response = client.post("/api/scans/", {"project": authorized.pk}, format="json")
    assert response.status_code == 201, response.content
    body = response.json()
    assert body["status"] == "running" and body["phase"] == "preparing"
    assert body["task_counts"] == {"queued": 1}


def test_unauthorized_repository_cannot_be_scanned(client, project):
    response = client.post("/api/scans/", {"project": project.pk}, format="json")
    assert response.status_code == 400
    assert "authorization" in response.json()["project"]


def test_project_without_repository_cannot_be_scanned(client, user):
    bare = Project.objects.create(owner=user, name="bare")
    assert client.post("/api/scans/", {"project": bare.pk}, format="json").status_code == 400


def test_one_active_scan_per_project(client, authorized):
    assert client.post("/api/scans/", {"project": authorized.pk}, format="json").status_code == 201
    assert client.post("/api/scans/", {"project": authorized.pk}, format="json").status_code == 400


def _other_users_scan():
    other = User.objects.create_user("mallory", password="test-only-password-456")
    project = Project.objects.create(owner=other, name="theirs")
    Repository.objects.create(
        project=project,
        owner="m",
        name="r",
        clone_url="https://github.com/m/r.git",
        authorized_at=timezone.now(),
    )
    from scans.models import Scan

    return Scan.objects.create(project=project, repository=project.repository, created_by=other)


def test_cannot_scan_or_see_other_users_projects(client, authorized):
    theirs = _other_users_scan()
    assert (
        client.post("/api/scans/", {"project": theirs.project_id}, format="json").status_code == 400
    )
    assert client.get(f"/api/scans/{theirs.pk}/").status_code == 404
    assert client.get("/api/scans/").json() == []


def test_detail_tasks_findings_audit_and_cancel(client, authorized):
    scan_id = client.post("/api/scans/", {"project": authorized.pk}, format="json").json()["id"]
    detail = client.get(f"/api/scans/{scan_id}/").json()
    assert detail["project_name"] == "orders-app"

    tasks = client.get(f"/api/scans/{scan_id}/tasks/").json()
    assert [t["type"] for t in tasks] == ["PREPARE_REPOSITORY"]
    assert client.get(f"/api/scans/{scan_id}/findings/").json() == []

    audit = client.get(f"/api/scans/{scan_id}/audit/").json()
    assert audit["transitions"][0]["to_state"] == "running"

    cancelled = client.post(f"/api/scans/{scan_id}/cancel/").json()
    assert cancelled["status"] == "cancelled"
    assert client.get(f"/api/scans/?project={authorized.pk}").json()[0]["id"] == scan_id
