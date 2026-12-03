"""GitHub tools (design doc §11): create_branch, create_pull_request.

System-only (never an LLM agent) and approval-gated: the Tool Executor refuses both unless an
Approval(decision=approved) exists for this finding *and this patch* (design rule 6).
The branch is pushed from the tested, patched workspace with the token in a per-command
HTTP header — never in a URL, a remote config or on disk.
"""

from __future__ import annotations

import os
import subprocess

from django.conf import settings
from pydantic import Field

from tools.registry import ToolArgs, ToolContext, ToolDenied, ToolError, tool

BRANCH = r"^vibeshield/fix-[a-z0-9][a-z0-9-]{0,60}$"
GIT = [
    "git",
    "-c",
    "safe.directory=*",
    "-c",
    "core.hooksPath=/dev/null",
    "-c",
    "protocol.file.allow=never",
]


def _context(ctx: ToolContext, patch_id: int):
    from remediation.models import Patch, PatchStatus
    from scans.workspace import patched_dir

    patch = (
        Patch.objects.select_related("finding__scan__repository")
        .filter(pk=patch_id, finding_id=ctx.finding_id)
        .first()
    )
    if patch is None:
        raise ToolDenied("patch_id must be a patch of this finding")
    if patch.status != PatchStatus.TESTED_OK:
        raise ToolDenied("only a patch that passed verification can be pushed")
    repository = patch.finding.scan.repository
    if repository.provider != "github" or repository.authorized_at is None:
        raise ToolDenied("pull requests need an authorized GitHub repository")
    workspace = patched_dir(patch.finding.scan_id, patch.pk)
    if not workspace.is_dir():
        raise ToolError("the patched workspace is missing; re-run verification")
    return patch, repository, workspace


def _git(workspace, *args, extra=()):
    env = {**os.environ, "GIT_TERMINAL_PROMPT": "0", "GIT_ASKPASS": "/bin/false"}
    done = subprocess.run(  # noqa: S603 — fixed argv, no shell
        [*GIT, *extra, *args],
        cwd=workspace,
        env=env,
        capture_output=True,
        text=True,
        timeout=settings.GIT_TIMEOUT_SECONDS,
        check=False,
    )
    if done.returncode != 0:
        raise ToolError(f"git {args[0]} failed: {done.stderr.strip()[-500:]}")
    return done.stdout.strip()


def push_branch(workspace, branch: str, token: str | None = None) -> None:
    """Separate function so tests can replace the network push. `token` is the project
    owner's own GitHub token (D-051)."""
    from integrations.github import auth_header_for_git

    _git(
        workspace,
        "push",
        "origin",
        f"{branch}:refs/heads/{branch}",
        extra=("-c", f"http.extraHeader={auth_header_for_git(token)}"),
    )


def _owner_token(repository) -> str:
    from integrations.credentials import token_for_user

    return token_for_user(repository.project.owner)


class BranchArgs(ToolArgs):
    patch_id: int = Field(ge=1)
    branch: str = Field(pattern=BRANCH)
    commit_message: str = Field(min_length=5, max_length=500)


@tool("create_branch", BranchArgs, timeout_seconds=300)
def create_branch(ctx: ToolContext, args: BranchArgs) -> dict:
    patch, repository, workspace = _context(ctx, args.patch_id)
    identity = (
        "-c",
        "user.name=VibeShield",
        "-c",
        "user.email=vibeshield@users.noreply.github.com",
    )
    _git(workspace, "checkout", "-q", "-B", args.branch)
    _git(workspace, "add", "-A")
    _git(workspace, "commit", "-q", "-m", args.commit_message, extra=identity)
    commit = _git(workspace, "rev-parse", "HEAD")
    push_branch(workspace, args.branch, token=_owner_token(repository))
    return {"branch": args.branch, "commit": commit, "repository": str(repository)}


class PullRequestArgs(ToolArgs):
    patch_id: int = Field(ge=1)
    branch: str = Field(pattern=BRANCH)
    title: str = Field(min_length=5, max_length=200)
    body: str = Field(max_length=60_000)


@tool("create_pull_request", PullRequestArgs, timeout_seconds=60)
def create_pull_request(ctx: ToolContext, args: PullRequestArgs) -> dict:
    from integrations.github import GitHubError, get_github_client

    patch, repository, _ = _context(ctx, args.patch_id)
    try:
        pr = get_github_client(_owner_token(repository)).create_pull_request(
            repository.owner,
            repository.name,
            head=args.branch,
            base=repository.default_branch,
            title=args.title,
            body=args.body,
        )
    except GitHubError as exc:
        raise ToolError(str(exc)) from exc
    return {"number": pr.get("number"), "url": pr.get("html_url", ""), "branch": args.branch}
