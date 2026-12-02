"""GET /api/findings/: findings from the latest scan of each of the user's projects."""

import pytest
from rest_framework.test import APIClient

from findings.models import Finding
from projects.models import Project, Repository, User
from scans.models import Scan

pytestmark = pytest.mark.django_db


def make_finding(scan, title):
    return Finding.objects.create(
        scan=scan,
        category="injection",
        title=title,
        severity="high",
        confidence=0.8,
        source="semgrep",
    )


def test_lists_latest_scan_of_each_project_only(user, project, scan):
    make_finding(scan, "old scan finding")
    newer = Scan.objects.create(project=project, repository=project.repository, created_by=user)
    make_finding(newer, "latest finding")
    client = APIClient()
    client.force_authenticate(user)
    rows = client.get("/api/findings/").json()
    assert [r["title"] for r in rows] == ["latest finding"]
    assert rows[0]["project_name"] == project.name and rows[0]["scan"] == newer.pk


def test_other_users_findings_are_not_listed(user, scan):
    other = User.objects.create_user("someone", password="test-only-password-456")
    other_project = Project.objects.create(owner=other, name="theirs")
    repo = Repository.objects.create(
        project=other_project,
        owner="someone",
        name="theirs",
        clone_url="https://github.com/someone/theirs.git",
    )
    make_finding(
        Scan.objects.create(project=other_project, repository=repo, created_by=other), "not mine"
    )
    make_finding(scan, "mine")
    client = APIClient()
    client.force_authenticate(user)
    assert [r["title"] for r in client.get("/api/findings/").json()] == ["mine"]
