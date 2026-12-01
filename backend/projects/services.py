"""Project and repository services (Feature 1)."""

from __future__ import annotations

from pathlib import Path

from django.conf import settings
from django.db import transaction
from django.utils import timezone
from pydantic import ValidationError as PydanticValidationError
from rest_framework.exceptions import PermissionDenied, ValidationError

from integrations.github import (
    GitHubError,
    RepositoryNotAuthorized,
    parse_repository,
    verify_repository_access,
)
from projects.models import Project, Repository
from projects.scan_settings import normalize


def clean_scan_settings(raw) -> dict:
    try:
        return normalize(raw)
    except PydanticValidationError as exc:
        raise ValidationError(
            {"scan_settings": [f"{'.'.join(map(str, e['loc']))}: {e['msg']}" for e in exc.errors()]}
        ) from exc


def list_benchmarks() -> list[dict]:
    """Intentionally vulnerable benchmark apps shipped in this repository (Feature 20)."""
    root = Path(settings.BENCHMARKS_ROOT)
    if not root.is_dir():
        return []
    apps = []
    for path in sorted(p for p in root.iterdir() if p.is_dir()):
        if (path / "VULNERABILITIES.md").is_file() and (path / "package.json").is_file():
            readme = path / "README.md"
            title = path.name
            if readme.is_file():
                first = readme.read_text(encoding="utf-8").splitlines()[:1]
                title = first[0].lstrip("# ").strip() if first else path.name
            apps.append({"name": path.name, "title": title})
    return apps


@transaction.atomic
def connect_github_repository(project: Project, user, repository: str) -> Repository:
    if project.owner_id != user.pk:
        raise PermissionDenied("Only the project owner can connect a repository.")
    try:
        owner, name = parse_repository(repository)
        result = verify_repository_access(user, owner, name)
    except RepositoryNotAuthorized as exc:
        raise PermissionDenied(str(exc)) from exc
    except GitHubError as exc:
        raise ValidationError({"repository": str(exc)}) from exc
    repo, _ = Repository.objects.update_or_create(
        project=project,
        defaults={
            "provider": "github",
            "owner": result.owner,
            "name": result.name,
            "default_branch": result.default_branch,
            "clone_url": result.clone_url,
            "authorized_at": timezone.now(),
            "authorization_evidence": result.evidence,
        },
    )
    return repo


@transaction.atomic
def connect_local_benchmark(project: Project, user, benchmark: str) -> Repository:
    """Benchmark apps live in this repository, which the user owns (D-031)."""
    if project.owner_id != user.pk:
        raise PermissionDenied("Only the project owner can connect a repository.")
    names = {b["name"] for b in list_benchmarks()}
    if benchmark not in names:
        raise ValidationError({"benchmark": f"Unknown benchmark app: {benchmark!r}"})
    repo, _ = Repository.objects.update_or_create(
        project=project,
        defaults={
            "provider": "local",
            "owner": "benchmarks",
            "name": benchmark,
            "default_branch": "main",
            "clone_url": f"file:///benchmarks/{benchmark}",
            "authorized_at": timezone.now(),
            "authorization_evidence": {
                "method": "local_benchmark",
                "note": "intentionally vulnerable app shipped in the VibeShield repository",
                "checked_at": timezone.now().isoformat(),
            },
        },
    )
    return repo
