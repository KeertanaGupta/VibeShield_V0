"""Shared pytest fixtures. Tests never call a real LLM, embedder, GitHub or Docker."""

import pytest


@pytest.fixture(autouse=True)
def _isolated_settings(settings, tmp_path):
    settings.WORKSPACES_ROOT = tmp_path / "workspaces"
    settings.LLM_PROVIDER = "mock"
    settings.EMBEDDING_PROVIDER = "fake"


@pytest.fixture
def user(db):
    from projects.models import User

    return User.objects.create_user(
        "keertana", password="test-only-password-123", github_username="keertana-test"
    )


@pytest.fixture
def project(user):
    from projects.models import Project, Repository

    project = Project.objects.create(owner=user, name="orders-app")
    Repository.objects.create(
        project=project,
        owner="keertana-test",
        name="orders-app",
        clone_url="https://github.com/keertana-test/orders-app.git",
    )
    return project


@pytest.fixture
def scan(project, user):
    from scans.models import Scan

    return Scan.objects.create(project=project, repository=project.repository, created_by=user)


@pytest.fixture
def finding(scan):
    from findings.models import Finding

    return Finding.objects.create(
        scan=scan,
        category="broken_access_control",
        title="IDOR on GET /api/orders/{id}",
        severity="high",
        confidence=0.7,
        route="/api/orders/{id}",
        http_method="GET",
        owasp_category="A01:2021",
        cwe_id="CWE-639",
        source="semgrep",
    )


@pytest.fixture
def workspace(scan):
    """A small fake repository checked out at the scan's workspace path."""
    from scans.workspace import repo_dir

    root = repo_dir(scan.pk)
    (root / "routes").mkdir(parents=True)
    (root / "node_modules" / "left-pad").mkdir(parents=True)
    (root / "package.json").write_text(
        '{"name": "orders-app", "scripts": {"start": "node app.js"}}'
    )
    (root / "app.js").write_text("const express = require('express');\nconst app = express();\n")
    (root / "routes" / "orders.js").write_text(
        "router.get('/api/orders/:id', async (req, res) => {\n"
        "  const order = await db.orders.findById(req.params.id);\n"
        "  res.json(order);\n"
        "});\n"
    )
    (root / "node_modules" / "left-pad" / "index.js").write_text("module.exports = 1;\n")
    return root
