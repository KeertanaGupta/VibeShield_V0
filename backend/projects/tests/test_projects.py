"""Projects and repository connection (Feature 1), incl. the authorization check (rule 7)."""

import pytest
from rest_framework.test import APIClient

from integrations import github
from projects.models import Project, User

pytestmark = pytest.mark.django_db


class FakeGitHub:
    login = "keertana-test"
    repos = {
        ("keertana-test", "orders-app"): {"admin": True, "push": True, "pull": True},
        ("someone-else", "readonly"): {"admin": False, "push": False, "pull": True},
    }

    def get_authenticated_user(self):
        return {"login": self.login}

    def get_repository(self, owner, name):
        if (owner, name) not in self.repos:
            raise github.GitHubError("Not Found", 404)
        return {
            "owner": {"login": owner},
            "name": name,
            "full_name": f"{owner}/{name}",
            "default_branch": "main",
            "clone_url": f"https://github.com/{owner}/{name}.git",
            "private": True,
            "permissions": self.repos[(owner, name)],
        }


@pytest.fixture(autouse=True)
def fake_github():
    github.set_client_factory(FakeGitHub)
    yield FakeGitHub
    github.set_client_factory(github.TokenGitHubClient)


@pytest.fixture
def client(user):
    c = APIClient()
    c.force_authenticate(user)
    return c


@pytest.fixture
def new_project(client):
    return client.post("/api/projects/", {"name": "shop"}, format="json").json()


def test_create_project_fills_default_settings(new_project):
    settings = new_project["scan_settings"]
    assert settings["start_mode"] == "npm" and settings["app_port"] == 3000
    assert len(settings["enabled_categories"]) == 5
    assert new_project["repository"] is None


def test_invalid_scan_settings_are_rejected(client):
    bad = {"name": "x", "scan_settings": {"start_command": "npm start; rm -rf /"}}
    assert client.post("/api/projects/", bad, format="json").status_code == 400
    unknown = {"name": "y", "scan_settings": {"run_as_root": True}}
    assert client.post("/api/projects/", unknown, format="json").status_code == 400


def test_duplicate_project_name(client, new_project):
    assert client.post("/api/projects/", {"name": "shop"}, format="json").status_code == 400


def test_projects_are_private_to_their_owner(client, new_project):
    other = User.objects.create_user("mallory", password="test-only-password-456")
    theirs = Project.objects.create(owner=other, name="theirs")
    assert [p["id"] for p in client.get("/api/projects/").json()] == [new_project["id"]]
    assert client.get(f"/api/projects/{theirs.pk}/").status_code == 404
    assert (
        client.post(
            f"/api/projects/{theirs.pk}/repository/", {"repository": "x/y"}, format="json"
        ).status_code
        == 404
    )


def test_connect_owned_github_repository(client, new_project):
    response = client.post(
        f"/api/projects/{new_project['id']}/repository/",
        {"repository": "https://github.com/keertana-test/orders-app"},
        format="json",
    )
    assert response.status_code == 201, response.content
    repo = response.json()["repository"]
    assert repo["provider"] == "github" and repo["name"] == "orders-app"
    assert repo["authorized_at"] is not None
    evidence = repo["authorization_evidence"]
    assert evidence["token_login"] == "keertana-test" and evidence["permissions"]["push"]


def test_repository_without_push_access_is_refused(client, new_project):
    response = client.post(
        f"/api/projects/{new_project['id']}/repository/",
        {"repository": "someone-else/readonly"},
        format="json",
    )
    assert response.status_code == 403


def test_unknown_repository_is_refused(client, new_project):
    response = client.post(
        f"/api/projects/{new_project['id']}/repository/", {"repository": "a/b"}, format="json"
    )
    assert response.status_code == 403


def test_token_of_another_account_is_refused(client, new_project, fake_github, monkeypatch):
    monkeypatch.setattr(fake_github, "login", "somebody-else")
    response = client.post(
        f"/api/projects/{new_project['id']}/repository/",
        {"repository": "keertana-test/orders-app"},
        format="json",
    )
    assert response.status_code == 403
    assert "belongs to @somebody-else" in response.json()["detail"]
    assert "Settings → GitHub" in response.json()["detail"]


def test_user_without_github_username_is_refused(client, user, new_project):
    user.github_username = ""
    user.save()
    response = client.post(
        f"/api/projects/{new_project['id']}/repository/",
        {"repository": "keertana-test/orders-app"},
        format="json",
    )
    assert response.status_code == 403


@pytest.mark.parametrize("value", ["not a repo", "https://gitlab.com/a/b", "a/b/c"])
def test_malformed_repository_reference(client, new_project, value):
    response = client.post(
        f"/api/projects/{new_project['id']}/repository/", {"repository": value}, format="json"
    )
    assert response.status_code == 400


@pytest.fixture
def benchmark_root(settings, tmp_path):
    root = tmp_path / "benchmarks"
    app = root / "orders-idor"
    app.mkdir(parents=True)
    (app / "README.md").write_text("# Orders IDOR benchmark\nINTENTIONALLY VULNERABLE\n")
    (app / "VULNERABILITIES.md").write_text("ground truth\n")
    (app / "package.json").write_text('{"name": "orders-idor"}')
    (app / "ground_truth.json").write_text('{"app": "orders-idor"}')
    (root / "not-an-app").mkdir()
    settings.BENCHMARKS_ROOT = root
    return root


def test_list_and_connect_local_benchmark(client, new_project, benchmark_root):
    assert client.get("/api/benchmarks/").json() == [
        {"name": "orders-idor", "title": "Orders IDOR benchmark"}
    ]
    response = client.post(
        f"/api/projects/{new_project['id']}/repository/",
        {"provider": "local", "benchmark": "orders-idor"},
        format="json",
    )
    assert response.status_code == 201
    repo = response.json()["repository"]
    assert repo["provider"] == "local" and repo["authorized_at"]
    bad = client.post(
        f"/api/projects/{new_project['id']}/repository/",
        {"provider": "local", "benchmark": "../../etc"},
        format="json",
    )
    assert bad.status_code == 400


def test_scan_settings_validation_for_real_apps(client):
    good = {
        "name": "real",
        "scan_settings": {
            "build_command": "npm run build",
            "setup_commands": ["npm run migrate", ""],
            "services": ["postgres", "postgres", "redis"],
            "env": {"SESSION_SECRET": "test-only", "DB_HOST": "{postgres}"},
            "test_accounts": {
                "login_mode": "cookie",
                "username_field": "email",
                "users": [{"username": "a@x.test", "password": "p"}],
            },
        },
    }
    saved = client.post("/api/projects/", good, format="json").json()["scan_settings"]
    assert saved["services"] == ["postgres", "redis"] and saved["setup_commands"] == [
        "npm run migrate"
    ]
    for bad in (
        {"build_command": "npm run build && curl evil"},
        {"services": ["oracle"]},
        {"env": {"BAD-NAME": "x"}},
        {"setup_commands": ["rm -rf / ; echo"]},
    ):
        assert (
            client.post(
                "/api/projects/", {"name": "x", "scan_settings": bad}, format="json"
            ).status_code
            == 400
        )


def test_benchmark_sandbox_settings_are_applied(client, new_project, settings):
    from pathlib import Path

    settings.BENCHMARKS_ROOT = Path("/benchmarks")
    if not Path("/benchmarks/invoices-pg").is_dir():
        pytest.skip("benchmarks are not mounted")
    client.post(
        f"/api/projects/{new_project['id']}/repository/",
        {"provider": "local", "benchmark": "invoices-pg"},
        format="json",
    )
    cfg = client.get(f"/api/projects/{new_project['id']}/").json()["scan_settings"]
    assert cfg["build_command"] == "npm run build" and cfg["services"] == ["postgres"]
    assert cfg["test_accounts"]["login_mode"] == "cookie"
    assert cfg["test_accounts"]["username_field"] == "email"
