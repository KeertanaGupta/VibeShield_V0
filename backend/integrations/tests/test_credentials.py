"""D-051: per-user GitHub tokens, checked with GitHub and stored encrypted."""

import pytest
from rest_framework.test import APIClient

from integrations import credentials
from integrations.github import GitHubError, TokenGitHubClient
from integrations.models import GitHubCredential

pytestmark = pytest.mark.django_db

TOKEN = "github_pat_" + "A1b2C3d4E5" * 4 + "wxyz"


@pytest.fixture
def github_account(monkeypatch):
    account = {"login": "keertana-test"}

    def who(self):
        if self._token != TOKEN:
            raise GitHubError("GitHub GET /user -> 401: Bad credentials", 401)
        return account

    monkeypatch.setattr(TokenGitHubClient, "get_authenticated_user", who)
    return account


def test_token_is_checked_and_stored_encrypted(user, github_account):
    data = credentials.save_token(user, TOKEN)
    assert data == {
        **data,
        "connected": True,
        "source": "saved",
        "github_login": "keertana-test",
        "token_last4": "wxyz",
    }
    stored = GitHubCredential.objects.get(user=user)
    assert TOKEN not in stored.token_encrypted
    assert credentials.token_for_user(user) == TOKEN


def test_token_of_another_github_account_is_rejected(user, github_account):
    github_account["login"] = "someone-else"
    with pytest.raises(credentials.CredentialError, match="belongs to @someone-else"):
        credentials.save_token(user, TOKEN)
    assert not GitHubCredential.objects.exists()


def test_bad_or_rejected_tokens(user, github_account):
    with pytest.raises(credentials.CredentialError, match="does not look like"):
        credentials.save_token(user, "hello")
    with pytest.raises(credentials.CredentialError, match="wrong or expired"):
        credentials.save_token(user, "github_pat_" + "Z" * 40)


def test_github_username_is_filled_from_the_token(user, github_account):
    user.github_username = ""
    user.save()
    credentials.save_token(user, TOKEN)
    user.refresh_from_db()
    assert user.github_username == "keertana-test"


def test_env_token_is_only_the_fallback(user, github_account, settings):
    settings.GITHUB_TOKEN = "ghp_" + "e" * 36
    assert credentials.token_for_user(user) == settings.GITHUB_TOKEN
    assert credentials.status(user)["source"] == "env"
    credentials.save_token(user, TOKEN)
    assert credentials.token_for_user(user) == TOKEN


def test_api_never_returns_the_token(user, github_account):
    client = APIClient()
    client.force_authenticate(user)
    saved = client.put("/api/auth/github-token/", {"token": TOKEN}, format="json")
    assert saved.status_code == 200 and TOKEN not in saved.content.decode()
    shown = client.get("/api/auth/github-token/")
    assert shown.json()["token_last4"] == "wxyz" and TOKEN not in shown.content.decode()
    bad = client.put("/api/auth/github-token/", {"token": "nope"}, format="json")
    assert bad.status_code == 400
    assert client.delete("/api/auth/github-token/").json()["connected"] is False
    assert not GitHubCredential.objects.exists()


def test_api_requires_login():
    assert APIClient().get("/api/auth/github-token/").status_code in (401, 403)
