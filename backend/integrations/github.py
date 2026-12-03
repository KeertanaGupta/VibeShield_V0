"""GitHub integration (D-005): fine-grained PAT from .env, behind a small interface.

The token is read from settings only, never from a request, never logged, and never written to
disk (clones pass it in a per-command HTTP header, not in the remote URL).
"""

from __future__ import annotations

import base64
import json
import re
import urllib.error
import urllib.request
from dataclasses import dataclass
from typing import Protocol

from django.conf import settings
from django.utils import timezone

API = "https://api.github.com"
NAME_RE = re.compile(r"^[A-Za-z0-9_.-]{1,100}$")
REPO_URL_RE = re.compile(
    r"^(?:https://github\.com/)?(?P<owner>[A-Za-z0-9-]{1,39})/(?P<name>[A-Za-z0-9_.-]{1,100}?)"
    r"(?:\.git)?/?$"
)


class GitHubError(Exception):
    def __init__(self, message: str, status: int | None = None):
        super().__init__(message)
        self.status = status


class RepositoryNotAuthorized(GitHubError):
    """The user does not own / cannot push to the repository (design rule 7)."""


def parse_repository(value: str) -> tuple[str, str]:
    match = REPO_URL_RE.match(value.strip())
    if not match:
        raise GitHubError("Use 'owner/name' or 'https://github.com/owner/name'.")
    return match["owner"], match["name"]


class GitHubClient(Protocol):
    def get_authenticated_user(self) -> dict: ...

    def get_repository(self, owner: str, name: str) -> dict: ...

    def create_branch(self, owner: str, name: str, branch: str, from_sha: str) -> dict: ...

    def get_branch_sha(self, owner: str, name: str, branch: str) -> str: ...

    def put_file(
        self,
        owner: str,
        name: str,
        path: str,
        content: bytes,
        branch: str,
        message: str,
        sha: str | None,
    ) -> dict: ...

    def get_file_sha(self, owner: str, name: str, path: str, ref: str) -> str | None: ...

    def create_pull_request(
        self, owner: str, name: str, *, head: str, base: str, title: str, body: str
    ) -> dict: ...


class TokenGitHubClient:
    """REST client authenticated with the fine-grained token from settings."""

    def __init__(self, token: str | None = None):
        self._token = token if token is not None else settings.GITHUB_TOKEN
        if not self._token:
            raise GitHubError("GITHUB_TOKEN is not configured. Add it to .env (see README).")

    def _request(self, method: str, path: str, payload: dict | None = None) -> dict:
        request = urllib.request.Request(
            API + path,
            data=json.dumps(payload).encode() if payload is not None else None,
            method=method,
            headers={
                "Accept": "application/vnd.github+json",
                "Authorization": f"Bearer {self._token}",
                "X-GitHub-Api-Version": "2022-11-28",
                "User-Agent": "VibeShield",
            },
        )
        try:
            with urllib.request.urlopen(request, timeout=30) as response:  # noqa: S310
                body = response.read()
                return json.loads(body) if body else {}
        except urllib.error.HTTPError as exc:
            detail = exc.read().decode(errors="replace")[:300]
            raise GitHubError(f"GitHub {method} {path} -> {exc.code}: {detail}", exc.code) from exc
        except urllib.error.URLError as exc:
            raise GitHubError(f"GitHub unreachable: {exc.reason}") from exc

    def get_authenticated_user(self) -> dict:
        return self._request("GET", "/user")

    def get_repository(self, owner: str, name: str) -> dict:
        return self._request("GET", f"/repos/{owner}/{name}")

    def get_branch_sha(self, owner: str, name: str, branch: str) -> str:
        ref = self._request("GET", f"/repos/{owner}/{name}/git/ref/heads/{branch}")
        return ref["object"]["sha"]

    def create_branch(self, owner: str, name: str, branch: str, from_sha: str) -> dict:
        return self._request(
            "POST",
            f"/repos/{owner}/{name}/git/refs",
            {"ref": f"refs/heads/{branch}", "sha": from_sha},
        )

    def get_file_sha(self, owner: str, name: str, path: str, ref: str) -> str | None:
        try:
            data = self._request("GET", f"/repos/{owner}/{name}/contents/{path}?ref={ref}")
        except GitHubError as exc:
            if exc.status == 404:
                return None
            raise
        return data.get("sha")

    def put_file(self, owner, name, path, content, branch, message, sha) -> dict:
        payload = {
            "message": message,
            "content": base64.b64encode(content).decode(),
            "branch": branch,
        }
        if sha:
            payload["sha"] = sha
        return self._request("PUT", f"/repos/{owner}/{name}/contents/{path}", payload)

    def create_pull_request(self, owner, name, *, head, base, title, body) -> dict:
        return self._request(
            "POST",
            f"/repos/{owner}/{name}/pulls",
            {"head": head, "base": base, "title": title, "body": body},
        )


_client_factory = TokenGitHubClient


def get_github_client(token: str | None = None) -> GitHubClient:
    """A client acting with `token` (the user's own token, D-051), else the `.env` token."""
    if _client_factory is TokenGitHubClient:
        return TokenGitHubClient(token or None)
    return _client_factory()  # test fake


def set_client_factory(factory) -> None:
    """Test hook: replace the client factory (e.g. with a fake)."""
    global _client_factory
    _client_factory = factory


@dataclass(frozen=True)
class AuthorizationResult:
    owner: str
    name: str
    default_branch: str
    clone_url: str
    evidence: dict


def verify_repository_access(user, owner: str, name: str) -> AuthorizationResult:
    """Design rule 7: the token's account must be the user's GitHub account and must have
    `admin` or `push` permission on the repository."""
    from integrations.credentials import token_for_user

    if not (NAME_RE.match(owner) and NAME_RE.match(name)):
        raise GitHubError("Invalid repository name.")
    token = token_for_user(user)
    if not token and _client_factory is TokenGitHubClient:
        raise RepositoryNotAuthorized(
            "Add your GitHub token first: open Settings → GitHub and save a token from your "
            "own GitHub account."
        )
    client = get_github_client(token)
    account = client.get_authenticated_user()
    login = account.get("login", "")
    if not user.github_username:
        raise RepositoryNotAuthorized(
            "Your GitHub account is not linked yet: save your GitHub token in Settings → GitHub."
        )
    if login.lower() != user.github_username.lower():
        raise RepositoryNotAuthorized(
            f"The GitHub token in use belongs to @{login}, not to your GitHub account "
            f"@{user.github_username}. Save your own token in Settings → GitHub."
        )
    try:
        repo = client.get_repository(owner, name)
    except GitHubError as exc:
        if exc.status in (403, 404):
            raise RepositoryNotAuthorized(
                "Repository not found or not accessible with the configured token."
            ) from exc
        raise
    permissions = repo.get("permissions") or {}
    if not (permissions.get("admin") or permissions.get("push")):
        raise RepositoryNotAuthorized("You need admin or push access to scan this repository.")
    return AuthorizationResult(
        owner=repo["owner"]["login"],
        name=repo["name"],
        default_branch=repo.get("default_branch") or "main",
        clone_url=repo["clone_url"],
        evidence={
            "method": "github_token",
            "token_login": login,
            "permissions": {k: bool(v) for k, v in permissions.items()},
            "private": bool(repo.get("private")),
            "full_name": repo.get("full_name"),
            "checked_at": timezone.now().isoformat(),
        },
    )


def auth_header_for_git(token: str | None = None) -> str:
    """`http.extraHeader` value for git clone/push — keeps the token out of remote URLs.
    `token` is the project owner's own token (D-051); the `.env` token is the fallback."""
    token = token or settings.GITHUB_TOKEN
    if not token:
        raise GitHubError("No GitHub token: save one in Settings → GitHub.")
    basic = base64.b64encode(f"x-access-token:{token}".encode()).decode()
    return f"Authorization: Basic {basic}"
