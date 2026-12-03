"""PREPARE_REPOSITORY handler: put the repository at /workspaces/scan-<id>/repo.

- GitHub: `git clone` with the token in a per-command `http.extraHeader` (never in the URL or
  .git/config). Submodules and the file protocol are disabled.
- Local benchmark (D-031): copy the app from /benchmarks (read-only mount) and commit it, so
  every repository tool (incl. inspect_git_diff) works the same way.
Cloning does not execute repository code.
"""

from __future__ import annotations

import os
import shutil
import subprocess
from pathlib import Path

from django.conf import settings

from agents.handlers import NonRetryableError, handler
from agents.models import TaskType
from agents.schemas import AgentResult, EvidenceItem
from integrations.github import auth_header_for_git
from scans.indexing import index_workspace
from scans.workspace import repo_dir, scan_dir

COPY_IGNORE = shutil.ignore_patterns("node_modules", ".git", ".next", "dist", "build", "*.log")
SAFE_GIT = [
    "git",
    "-c",
    "protocol.file.allow=never",
    "-c",
    "core.hooksPath=/dev/null",
    "-c",
    "core.symlinks=false",
    "-c",
    "safe.directory=*",
]


def _git(args: list[str], cwd: Path | None = None, extra_config: list[str] | None = None) -> str:
    command = [*SAFE_GIT, *(extra_config or []), *args]
    env = {**os.environ, "GIT_TERMINAL_PROMPT": "0", "GIT_ASKPASS": "/bin/false"}
    try:
        completed = subprocess.run(  # noqa: S603 — fixed argv, no shell
            command,
            cwd=cwd,
            env=env,
            capture_output=True,
            text=True,
            timeout=settings.GIT_TIMEOUT_SECONDS,
            check=False,
        )
    except subprocess.TimeoutExpired as exc:
        raise RuntimeError("git timed out") from exc
    if completed.returncode != 0:
        # never echo the command line: it may carry the auth header
        raise RuntimeError(f"git {args[0]} failed: {completed.stderr.strip()[-500:]}")
    return completed.stdout.strip()


def _clone_github(repository, dest: Path) -> None:
    from integrations.credentials import token_for_user

    header = auth_header_for_git(token_for_user(repository.project.owner))
    _git(
        [
            "clone",
            "--no-tags",
            "--branch",
            repository.default_branch,
            "--",
            repository.clone_url,
            str(dest),
        ],
        extra_config=["-c", f"http.extraHeader={header}"],
    )


def _copy_local(repository, dest: Path) -> None:
    source = Path(settings.BENCHMARKS_ROOT) / repository.name
    if not source.is_dir():
        raise NonRetryableError(f"benchmark app not found: {repository.name}", "repo_missing")
    shutil.copytree(source, dest, ignore=COPY_IGNORE, symlinks=True)
    identity = ["-c", "user.name=VibeShield", "-c", "user.email=vibeshield@localhost"]
    _git(["init", "-q", "-b", "main"], cwd=dest)
    _git(["add", "-A"], cwd=dest)
    _git(
        ["commit", "-q", "-m", f"benchmark snapshot: {repository.name}"],
        cwd=dest,
        extra_config=identity,
    )


def _count_files(root: Path) -> int:
    total = 0
    for _, dirs, files in os.walk(root):
        dirs[:] = [d for d in dirs if d != ".git"]
        total += len(files)
    return total


@handler(TaskType.PREPARE_REPOSITORY)
def prepare_repository(task) -> AgentResult:
    scan = task.scan
    repository = scan.repository
    if repository.authorized_at is None:
        raise NonRetryableError("repository is not authorized (design rule 7)", "unauthorized")
    workdir = scan_dir(scan.pk)
    if workdir.exists():
        shutil.rmtree(workdir)
    workdir.mkdir(parents=True)
    dest = repo_dir(scan.pk)

    if repository.provider == "github":
        _clone_github(repository, dest)
    elif repository.provider == "local":
        _copy_local(repository, dest)
    else:
        raise NonRetryableError(f"unsupported provider {repository.provider}", "bad_provider")

    commit_sha = _git(["rev-parse", "HEAD"], cwd=dest)
    type(scan).objects.filter(pk=scan.pk).update(commit_sha=commit_sha)
    files = _count_files(dest)
    index = index_workspace(scan, dest)  # code index for semantic retrieval (Feature 6)
    return AgentResult(
        status="succeeded",
        confidence=1.0,
        evidence=[
            EvidenceItem(
                kind="reasoning",
                summary=f"Checked out {repository} at {commit_sha[:12]} ({files} files)",
            )
        ],
        output={
            "commit_sha": commit_sha,
            "files": files,
            "provider": repository.provider,
            "code_index": index,
        },
    )
